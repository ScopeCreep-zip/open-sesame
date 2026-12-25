//! `sesame env` and `sesame export`: secrets as environment variables.

use sesame_types::v1::{GuardedRecord, GuardedWriter};
use std::io::{self, Write};
use std::process::ExitCode;

use crate::v1::cli::{ExportFormat, ProfileSpecs};
use crate::v1::ipc::{Bus, SecretEnv, fetch_multi_profile_secrets};

/// `sesame env`: run `command` with the secrets of `specs` in its
/// environment and `SESAME_PROFILES` naming them. The session with the
/// hub is left before the program starts.
pub(crate) async fn cmd_env(
    bus: &mut Bus,
    specs: &ProfileSpecs,
    prefix: Option<&str>,
    command: &[String],
) -> anyhow::Result<ExitCode> {
    let Some((program, args)) = command.split_first() else {
        anyhow::bail!("no command specified");
    };
    let secrets = fetch_multi_profile_secrets(bus.joined().await?, specs, prefix).await?;
    bus.leave().await;

    let profiles = specs.to_string();
    crate::v1::child::run_with_secrets(
        program.as_ref(),
        args,
        None,
        std::iter::once(("SESAME_PROFILES".as_ref(), profiles.as_ref())),
        secrets,
    )
    .await
}

/// A secret value as text for an export format. Formats are text, so a
/// non-UTF-8 value is an error, and NUL cannot be an environment value.
fn export_text(value: &[u8]) -> anyhow::Result<&str> {
    let text =
        std::str::from_utf8(value).map_err(|error| sesame_types::v1::Error::InvalidRecord {
            detail: "secret is not UTF-8 and cannot be exported as text",
            cause: sesame_types::v1::PrivateCause::new(error),
        })?;
    anyhow::ensure!(
        !text.contains('\0'),
        "secret contains a NUL byte, which no environment value can hold"
    );
    Ok(text)
}

/// Borrow the validated export fields. Only the selected presentation owns
/// quoting; the JSON serializer never receives an internal message.
struct Export<'a>(Vec<(&'a str, &'a str)>);

impl<'a> TryFrom<&'a SecretEnv> for Export<'a> {
    type Error = anyhow::Error;

    fn try_from(secrets: &'a SecretEnv) -> anyhow::Result<Self> {
        let mut fields = Vec::new();
        fields.try_reserve_exact(secrets.len())?;
        for (name, value) in secrets.entries() {
            fields.push((name, export_text(value)?));
        }
        Ok(Self(fields))
    }
}

impl Export<'_> {
    fn render(mut self, format: ExportFormat, limit: usize) -> anyhow::Result<GuardedRecord> {
        let mut out = GuardedWriter::new(limit);
        match format {
            ExportFormat::Json => {
                use serde::Serializer as _;
                self.0.sort_unstable_by_key(|&(name, _)| name);
                let encoded = serde_json::Serializer::new(&mut out).collect_map(self.0);
                // Preserve a storage refusal even if JSON wraps the I/O error.
                out.flush()?;
                encoded?;
                out.write_all(b"\n")?;
            }
            ExportFormat::Shell | ExportFormat::Dotenv => {
                let shell = matches!(format, ExportFormat::Shell);
                for (name, value) in self.0 {
                    // A prefix comes from the operator and is inserted verbatim.
                    anyhow::ensure!(
                        !name.is_empty()
                            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                            && (!shell || !name.as_bytes()[0].is_ascii_digit()),
                        "invalid variable name for text assignment"
                    );
                    if shell {
                        write!(out, "export {name}='")?;
                    } else {
                        write!(out, "{name}=\"")?;
                    }
                    let mut start = 0;
                    for (index, byte) in value.bytes().enumerate() {
                        let escape = match (shell, byte) {
                            (true, b'\'') => r"'\''",
                            (false, b'\\') => r"\\",
                            (false, b'"') => "\\\"",
                            (false, b'\n') => r"\n",
                            (false, b'\r') => r"\r",
                            _ => continue,
                        };
                        out.write_all(&value.as_bytes()[start..index])?;
                        out.write_all(escape.as_bytes())?;
                        start = index + 1;
                    }
                    out.write_all(&value.as_bytes()[start..])?;
                    out.write_all(if shell { b"'\n" } else { b"\"\n" })?;
                }
            }
        }
        Ok(out.finish()?)
    }
}

fn write_export(
    secrets: SecretEnv,
    format: ExportFormat,
    limit: usize,
    mut destination: impl Write,
) -> anyhow::Result<()> {
    let document = Export::try_from(&secrets)?.render(format, limit)?;
    drop(secrets);
    destination.write_all(document.as_ref())?;
    Ok(destination.flush()?)
}

/// `sesame export`: validate and render the entire document before writing.
/// A destination error can leave a prefix; never restart the document.
pub(crate) async fn cmd_export(
    bus: &mut Bus,
    specs: &ProfileSpecs,
    format: ExportFormat,
    prefix: Option<&str>,
) -> anyhow::Result<()> {
    let secrets = fetch_multi_profile_secrets(bus.joined().await?, specs, prefix).await?;
    bus.leave().await;
    // Keep short writes out of the shared line buffer on Unix.
    #[cfg(unix)]
    let destination = {
        use std::os::fd::AsFd as _;
        std::fs::File::from(io::stdout().as_fd().try_clone_to_owned()?)
    };
    #[cfg(not(unix))]
    let destination = io::stdout().lock();
    write_export(secrets, format, usize::MAX, destination)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secrets(pairs: &[(&str, &[u8])]) -> SecretEnv {
        let mut env = SecretEnv::default();
        for &(name, value) in pairs {
            env.retain_first(name.to_owned(), value).unwrap();
        }
        env
    }

    fn render_export(
        secrets: &SecretEnv,
        format: ExportFormat,
    ) -> anyhow::Result<sesame_types::v1::GuardedText> {
        let document = Export::try_from(secrets)?.render(format, usize::MAX)?;
        Ok(sesame_types::v1::GuardedText::try_from(document)?)
    }

    #[test]
    fn shell_export_round_trips_through_sh() {
        let value: &[u8] = b"it's $HOME `id` !x \\n\nsecond\"line";
        let doc = render_export(&secrets(&[("K", value)]), ExportFormat::Shell).unwrap();
        let out = std::process::Command::new("sh")
            .args(["-c", "eval \"$1\"; printf '%s' \"$K\"", "_", doc.as_ref()])
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, value);
    }

    #[test]
    fn dotenv_escapes_quotes_backslashes_and_newlines() {
        let doc = render_export(&secrets(&[("K", b"a\"b\\c\nd")]), ExportFormat::Dotenv).unwrap();
        assert_eq!(doc, "K=\"a\\\"b\\\\c\\nd\"\n");
    }

    #[test]
    fn json_export_is_valid_json_in_order() {
        let doc = render_export(
            &secrets(&[("B", b"x\"\n\x01"), ("A", b"y")]),
            ExportFormat::Json,
        )
        .unwrap();
        assert_eq!(doc, "{\"A\":\"y\",\"B\":\"x\\\"\\n\\u0001\"}\n");
        let parsed: serde_json::Value =
            sesame_types::v1::archive::decode(doc.as_ref().as_bytes()).unwrap();
        assert_eq!(parsed["B"], "x\"\n\u{1}");
        assert_eq!(parsed["A"], "y");
    }

    #[test]
    fn failed_exports_publish_no_prefix() {
        for format in [
            ExportFormat::Shell,
            ExportFormat::Dotenv,
            ExportFormat::Json,
        ] {
            let mut output = Vec::new();
            let valid = || secrets(&[("A", b"private-export-957"), ("B", "é🦀".as_bytes())]);
            let expected = render_export(&valid(), format).unwrap();
            let limit = expected.as_ref().len();
            for short in [0, limit / 2, limit - 1] {
                let error = write_export(valid(), format, short, &mut output).unwrap_err();
                assert_eq!(
                    error.downcast_ref::<io::Error>().unwrap().kind(),
                    io::ErrorKind::WriteZero
                );
                assert!(!format!("{error:#} {error:?} {error:#?}").contains("private-export-957"));
                assert_eq!(output, b"");
            }
            for (invalid, expected) in [
                (
                    &b"private-value-932\xff"[..],
                    "secret is not UTF-8 and cannot be exported as text",
                ),
                (
                    &b"private-value-932\0"[..],
                    "secret contains a NUL byte, which no environment value can hold",
                ),
            ] {
                let input = secrets(&[("A", b"private-export-957"), ("PRIVATE_NAME_321", invalid)]);
                let error = write_export(input, format, 0, &mut output).unwrap_err();
                assert_eq!(crate::v1::diagnostic(&error), expected);
                let rendered = format!("{error:#} {error:?} {error:#?}");
                for marker in [
                    "private-export-957",
                    "private-value-932",
                    "PRIVATE_NAME_321",
                ] {
                    assert!(!rendered.contains(marker));
                }
                assert_eq!(output, b"");
            }
            write_export(valid(), format, limit, &mut output).unwrap();
            assert_eq!(
                GuardedRecord::try_from(output.as_slice()).unwrap(),
                GuardedRecord::try_from(expected.as_ref().as_bytes()).unwrap()
            );
        }
    }

    #[test]
    fn assignment_names_are_checked_before_publication() {
        for format in [ExportFormat::Shell, ExportFormat::Dotenv] {
            for name in ["", "A B", "A;B", "A\nB"] {
                let mut output = Vec::new();
                assert!(
                    write_export(
                        secrets(&[("OK", b"first"), (name, b"private")]),
                        format,
                        usize::MAX,
                        &mut output
                    )
                    .is_err()
                );
                assert_eq!(output, b"");
            }
        }
        let numbered = secrets(&[("1K", b"value")]);
        assert!(render_export(&numbered, ExportFormat::Shell).is_err());
        assert_eq!(
            render_export(&numbered, ExportFormat::Dotenv).unwrap(),
            "1K=\"value\"\n"
        );
    }

    #[test]
    fn every_format_uses_the_first_successful_normalized_name() {
        use sesame_types::v1::secret_env::env_var_name;
        let mut env = SecretEnv::default();
        env.retain_first(env_var_name("z-k", None).unwrap(), b"first")
            .unwrap();
        env.retain_first("A".into(), b"").unwrap();
        env.retain_first(env_var_name("z.k", None).unwrap(), b"\xff")
            .unwrap();
        assert_eq!(env.len(), 2);
        let fields = Export::try_from(&env).unwrap();
        assert_eq!(
            fields.0[0].1.as_ptr(),
            env.entries().next().unwrap().1.as_ptr()
        );
        for (format, expected) in [
            (ExportFormat::Shell, "export Z_K='first'\nexport A=''\n"),
            (ExportFormat::Dotenv, "Z_K=\"first\"\nA=\"\"\n"),
            (ExportFormat::Json, "{\"A\":\"\",\"Z_K\":\"first\"}\n"),
        ] {
            assert_eq!(render_export(&env, format).unwrap(), expected);
        }
    }

    #[test]
    fn a_destination_failure_never_restarts_the_document() {
        struct Sink(usize);
        impl Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => Ok(2),
                    2 => {
                        assert_eq!(bytes.first(), Some(&b'K'));
                        Err(io::ErrorKind::BrokenPipe.into())
                    }
                    _ => panic!("retried failed export"),
                }
            }

            fn flush(&mut self) -> io::Result<()> {
                panic!("flushed a failed export")
            }
        }
        let mut sink = Sink(0);
        let error = write_export(
            secrets(&[("K", b"private-export-957")]),
            ExportFormat::Json,
            usize::MAX,
            &mut sink,
        )
        .unwrap_err();
        assert_eq!(sink.0, 2);
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert!(!format!("{error:#} {error:?} {error:#?}").contains("private-export-957"));
    }

    #[test]
    fn text_formats_refuse_unrepresentable_values() {
        for format in [
            ExportFormat::Shell,
            ExportFormat::Dotenv,
            ExportFormat::Json,
        ] {
            assert!(render_export(&secrets(&[("K", &[0xFF])]), format).is_err());
            assert!(render_export(&secrets(&[("K", b"a\0b")]), format).is_err());
        }
    }
}
