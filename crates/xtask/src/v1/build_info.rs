//! `cargo xtask build-info`: the record of one build, written beside the
//! packages it built, in `deb-buildinfo(5)`'s fields.
//!
//! A package's bytes carry the source's time (`SOURCE_DATE_EPOCH`, the
//! tagged commit's), so a rebuild of the same source makes the same
//! package. The time the build ran is recorded here instead, beside the
//! epoch it used, with the build's architecture, the versions of the tools
//! that built and packaged it, and the SHA-256 and size of every file it
//! made: the record ties a reproducible package to the run that produced
//! it, as `dpkg-genbuildinfo` ties a `.deb` to its build
//! (`Build-Date`, `Environment`, `Checksums-Sha256`).

use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

/// The record's format: `deb-buildinfo(5)`'s current version.
const FORMAT: &str = "1.0";

/// The source the packages are built from.
const SOURCE: &str = "open-sesame";

/// What one build record states.
pub(super) struct Build<'a> {
    pub(super) version: &'a str,
    pub(super) architecture: &'a str,
    /// The programs whose `--version` is recorded: the toolchain and the
    /// packaging tools.
    pub(super) tools: &'a [String],
    /// The files the build made, each recorded by name, size and SHA-256.
    pub(super) files: &'a [PathBuf],
}

/// Write the record of `build` to `output`, relative to `root`.
pub(super) fn build_info(root: &Path, output: &Path, build: &Build<'_>) -> Result<()> {
    let output = root.join(output);
    let record = record(root, build, source_date_epoch()?, now()?)?;
    fs::write(&output, record).with_context(|| format!("write {}", output.display()))?;
    println!("created {}", output.display());
    Ok(())
}

/// `SOURCE_DATE_EPOCH`: required, since the packages' bytes depend on it
/// and the record states what they were built with.
#[expect(
    clippy::disallowed_methods,
    reason = "SOURCE_DATE_EPOCH is the build's input the record states; no layout reads it"
)]
fn source_date_epoch() -> Result<u64> {
    let value = std::env::var("SOURCE_DATE_EPOCH")
        .context("SOURCE_DATE_EPOCH is not set: the packages' time is the tagged commit's")?;
    value
        .parse()
        .with_context(|| format!("SOURCE_DATE_EPOCH is not a count of seconds: {value:?}"))
}

/// The wall clock, in seconds since the Unix epoch.
fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("the clock is before 1970")?
        .as_secs())
}

/// The record's text.
fn record(root: &Path, build: &Build<'_>, epoch: u64, built_at: u64) -> Result<String> {
    if build.files.is_empty() {
        bail!("a build record lists the files the build made, and none were given");
    }
    let mut record = String::new();
    let _ = writeln!(record, "Format: {FORMAT}");
    let _ = writeln!(record, "Source: {SOURCE}");
    let mut names = Vec::with_capacity(build.files.len());
    let mut checksums = String::new();
    for file in build.files {
        let path = root.join(file);
        let name = path
            .file_name()
            .with_context(|| format!("{} names no file", path.display()))?
            .to_string_lossy()
            .into_owned();
        let (digest, size) = sha256(&path)?;
        let _ = writeln!(checksums, " {digest} {size} {name}");
        names.push(name);
    }
    let _ = writeln!(record, "Binary: {}", names.join(" "));
    let _ = writeln!(record, "Architecture: {}", build.architecture);
    let _ = writeln!(record, "Version: {}", build.version);
    let _ = write!(record, "Checksums-Sha256:\n{checksums}");
    let _ = writeln!(record, "Build-Architecture: {}", std::env::consts::ARCH);
    let _ = writeln!(record, "Build-Date: {}", rfc2822_utc(built_at)?);
    let _ = writeln!(record, "Build-Tools:");
    for tool in build.tools {
        let _ = writeln!(record, " {}", version_of(tool)?);
    }
    let _ = writeln!(record, "Environment:\n SOURCE_DATE_EPOCH=\"{epoch}\"");
    Ok(record)
}

/// The SHA-256 of `path` in hex, and its size in bytes.
fn sha256(path: &Path) -> Result<(String, u64)> {
    let mut file = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut size = 0_u64;
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .with_context(|| format!("read {}", path.display()))?;
        if read == 0 {
            break;
        }
        let chunk = buffer
            .get(..read)
            .context("a read longer than its buffer")?;
        hasher.update(chunk);
        size = size
            .checked_add(u64::try_from(read).context("a read longer than u64")?)
            .context("a file larger than u64 bytes")?;
    }
    Ok((hex::encode(hasher.finalize()), size))
}

/// The first line `tool --version` prints, `tool` a command line split on
/// whitespace (`rustc`, or `nix develop -c cargo deb` for a tool of the
/// devshell); a tool that cannot be run or that fails is an error, never a
/// line left out.
fn version_of(tool: &str) -> Result<String> {
    let mut words = tool.split_whitespace();
    let program = words.next().context("an empty tool")?;
    let output = match process::Command::new(program)
        .args(words)
        .arg("--version")
        .output()
    {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            bail!("{program} is not on PATH, so the version of {tool:?} cannot be recorded")
        }
        Err(error) => return Err(error).with_context(|| format!("run {tool} --version")),
    };
    if !output.status.success() {
        bail!("{tool} --version failed: {}", output.status);
    }
    String::from_utf8(output.stdout)
        .with_context(|| format!("{tool} --version printed no UTF-8"))?
        .lines()
        .next()
        .map(str::to_owned)
        .with_context(|| format!("{tool} --version printed nothing"))
}

/// `seconds` since the Unix epoch as `deb-changelog(5)`'s date (RFC 2822),
/// in UTC: the civil date from the day count (Howard Hinnant's
/// `civil_from_days`).
fn rfc2822_utc(seconds: u64) -> Result<String> {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = i64::try_from(seconds / 86_400).context("a date past i64 days")?;
    let of_day = seconds % 86_400;
    // 1970-01-01 is a Thursday.
    let weekday = usize::try_from((days + 4).rem_euclid(7)).context("a weekday index")?;
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    let month_name = usize::try_from(month - 1)
        .ok()
        .and_then(|index| MONTHS.get(index))
        .context("a month outside the year")?;
    let weekday_name = WEEKDAYS
        .get(weekday)
        .context("a weekday outside the week")?;
    Ok(format!(
        "{weekday_name}, {day:02} {month_name} {year} {:02}:{:02}:{:02} +0000",
        of_day / 3_600,
        of_day % 3_600 / 60,
        of_day % 60
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Dates whose RFC 2822 form is known: the epoch, a leap day, a known
    /// instant.
    #[test]
    fn a_date_is_written_as_the_changelog_writes_it() {
        assert_eq!(rfc2822_utc(0).unwrap(), "Thu, 01 Jan 1970 00:00:00 +0000");
        assert_eq!(
            rfc2822_utc(951_782_400).unwrap(),
            "Tue, 29 Feb 2000 00:00:00 +0000"
        );
        assert_eq!(
            rfc2822_utc(1_700_000_000).unwrap(),
            "Tue, 14 Nov 2023 22:13:20 +0000"
        );
    }

    /// The record states the epoch and the build's time apart, and every
    /// file by name, size and SHA-256.
    #[test]
    fn the_record_holds_the_epoch_the_build_time_and_every_file() {
        let scratch = tempfile::tempdir().unwrap();
        fs::write(scratch.path().join("a.deb"), b"abc").unwrap();
        let files = [PathBuf::from("a.deb")];
        let build = Build {
            version: "1.2.3",
            architecture: "amd64",
            tools: &[],
            files: &files,
        };
        let record = record(scratch.path(), &build, 1_700_000_000, 0).unwrap();
        assert!(record.contains("Environment:\n SOURCE_DATE_EPOCH=\"1700000000\"\n"));
        assert!(record.contains("Build-Date: Thu, 01 Jan 1970 00:00:00 +0000\n"));
        // SHA-256 of "abc" (FIPS 180-2, appendix B.1).
        assert!(record.contains(
            " ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad 3 a.deb\n"
        ));
        assert!(record.starts_with("Format: 1.0\nSource: open-sesame\nBinary: a.deb\n"));
    }

    /// A record of no files is refused: it would vouch for nothing.
    #[test]
    fn a_record_of_no_files_is_refused() {
        let build = Build {
            version: "1.2.3",
            architecture: "amd64",
            tools: &[],
            files: &[],
        };
        assert!(record(Path::new("/"), &build, 0, 0).is_err());
    }
}
