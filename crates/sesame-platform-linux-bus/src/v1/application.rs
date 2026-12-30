//! Starting applications over the session bus: the Desktop Entry
//! Specification's D-Bus activation (`org.freedesktop.Application` on the
//! application's well-known name), in the call shapes `gdesktopappinfo.c`
//! of `GLib` sends.

use super::dbus::Session;
use sesame_types::v1::PrivateCause;
use sesame_types::v1::exact::identifier::Text;
use std::collections::HashMap;
use zbus::DBusError as _;
use zbus::Variant;
use zbus::fdo;

/// The object path of application `app_id`: `/` then the ID with `.` as
/// `/` and `-` as `_`.
#[must_use]
pub fn object_path(app_id: &str) -> String {
    format!("/{}", app_id.replace('.', "/").replace('-', "_"))
}

/// What an activation asks of the application.
#[derive(Debug, Clone, Copy)]
pub enum Activation<'a> {
    /// Start, or present its main window (`Activate`).
    Activate,
    /// Open these files or URLs (`Open`).
    Open(&'a [Text]),
    /// Run desktop action `action` (`ActivateAction`).
    Action(&'a str),
}

/// Why an activation call did not succeed.
#[derive(Debug, thiserror::Error)]
pub enum ActivationError {
    /// No process of the application ran: nothing owned its bus name
    /// before the call, and the bus answered that it has no service for
    /// the name or could not start one. The requested operation did not
    /// happen.
    #[error("application not started")]
    NotStarted(#[source] PrivateCause),
    /// The call was sent and what the application did with it is unknown:
    /// any reply of a running application (an error it returns may follow
    /// work it did), a service that started and ended, no reply, a lost
    /// connection.
    #[error("application activation completion unknown")]
    Unknown(#[source] PrivateCause),
}

fn not_started(error: zbus::Error) -> ActivationError {
    ActivationError::NotStarted(PrivateCause::new(error))
}

/// The error names with which the bus, answering a call to a name nothing
/// owned, says it started no process for it: it knows no service of the
/// name, or failed before the service's program ran. The set is closed: a
/// name outside it starts nothing a second time. `Spawn.ChildExited` and
/// `Spawn.ChildSignaled` are outside it because the program ran,
/// `Spawn.Failed` because it says nothing of whether one did.
const NOT_STARTED: [&str; 11] = [
    "org.freedesktop.DBus.Error.ServiceUnknown",
    "org.freedesktop.DBus.Error.NameHasNoOwner",
    "org.freedesktop.DBus.Error.Spawn.ExecFailed",
    "org.freedesktop.DBus.Error.Spawn.ForkFailed",
    "org.freedesktop.DBus.Error.Spawn.FailedToSetup",
    "org.freedesktop.DBus.Error.Spawn.ConfigInvalid",
    "org.freedesktop.DBus.Error.Spawn.ServiceNotValid",
    "org.freedesktop.DBus.Error.Spawn.ServiceNotFound",
    "org.freedesktop.DBus.Error.Spawn.PermissionsInvalid",
    "org.freedesktop.DBus.Error.Spawn.FileInvalid",
    "org.freedesktop.DBus.Error.Spawn.NoMemory",
];

/// Whether `error` is an error reply named in [`NOT_STARTED`]. The name is
/// read from either form zbus gives an error reply: [`zbus::Error::FDO`]
/// for the names `fdo::Error` defines (`From<Message> for Error` of zbus
/// 6.5.0), [`zbus::Error::MethodError`] for the rest.
fn bus_started_nothing(error: &zbus::Error) -> bool {
    let named = |name: &str| NOT_STARTED.contains(&name);
    match error {
        zbus::Error::FDO(error) => named(error.name().as_str()),
        zbus::Error::MethodError(name, ..) => named(name.as_str()),
        _ => false,
    }
}

/// `error`, answering a call to a name that was `owned` or not before it.
fn classify(error: zbus::Error, owned: bool) -> ActivationError {
    if !owned && bus_started_nothing(&error) {
        not_started(error)
    } else {
        ActivationError::Unknown(PrivateCause::new(error))
    }
}

/// The platform data of a call: the activation token, as
/// `activation-token` and as `desktop-startup-id`.
fn platform_data(token: Option<&str>) -> HashMap<&'static str, Variant<'_>> {
    let mut data = HashMap::new();
    if let Some(token) = token {
        data.insert("activation-token", Variant::from(token));
        data.insert("desktop-startup-id", Variant::from(token));
    }
    data
}

/// Activate application `app_id` over `session` and wait for its reply.
/// The call has no deadline of its own; a call abandoned at the caller's
/// deadline is of unknown completion.
///
/// # Errors
///
/// [`ActivationError::NotStarted`] when no process of the application
/// ran, [`ActivationError::Unknown`] for every other failure.
pub async fn activate(
    session: &Session,
    app_id: &str,
    activation: Activation<'_>,
    token: Option<&str>,
) -> Result<(), ActivationError> {
    // Nothing is sent to the application before the call below.
    let session = &session.0;
    let name = zbus::names::BusName::try_from(app_id).map_err(not_started)?;
    let owned = fdo::DBusProxy::new(session)
        .await
        .map_err(not_started)?
        .name_has_owner(name)
        .await
        .map_err(|e| not_started(e.into()))?;
    let path = object_path(app_id);
    let proxy = zbus::Proxy::new(
        session,
        app_id,
        path.as_str(),
        "org.freedesktop.Application",
    )
    .await
    .map_err(not_started)?;
    let data = platform_data(token);
    let called = match activation {
        Activation::Activate => proxy.call_method("Activate", &(data,)).await,
        Activation::Open(uris) => {
            let uris: Vec<&str> = uris.iter().map(Text::as_str).collect();
            proxy.call_method("Open", &(uris, data)).await
        }
        Activation::Action(action) => {
            let parameters: Vec<Variant<'_>> = Vec::new();
            proxy
                .call_method("ActivateAction", &(action, parameters, data))
                .await
        }
    };
    called.map(|_| ()).map_err(|e| classify(e, owned))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_paths_follow_the_application_id() {
        assert_eq!(object_path("org.gnome.Nautilus"), "/org/gnome/Nautilus");
        assert_eq!(object_path("org.example.my-app"), "/org/example/my_app");
    }

    /// The error reply named `name`, as a message off the wire.
    fn reply(name: &str) -> zbus::message::Message {
        let call = zbus::message::Message::method_call("/", "Activate")
            .destination(":1.2")
            .build(&())
            .unwrap();
        zbus::message::Message::error(&call.header(), name)
            .build(&"description")
            .unwrap()
    }

    /// The two forms zbus gives the error reply named `name`: the one its
    /// conversion of the reply produces, and `MethodError` holding the name.
    fn forms(name: &str) -> [zbus::Error; 2] {
        let message = reply(name);
        let held: zbus::names::OwnedErrorName = message
            .header()
            .error_name()
            .expect("an error reply has a name")
            .to_owned()
            .into();
        [
            zbus::Error::from(message.clone()),
            zbus::Error::MethodError(held, None, message),
        ]
    }

    /// Only the bus's own refusal to start a name nothing owned says no
    /// process ran; the same error name from a running application says
    /// nothing of what it did first. Either form of the reply classifies
    /// alike.
    #[test]
    fn an_error_is_not_started_only_from_the_bus_for_an_unowned_name() {
        for name in NOT_STARTED {
            for error in forms(name) {
                let unowned = classify(error.clone(), false);
                assert!(
                    matches!(unowned, ActivationError::NotStarted(_)),
                    "{error:?}: {unowned:?}"
                );
                let owned = classify(error.clone(), true);
                assert!(
                    matches!(owned, ActivationError::Unknown(_)),
                    "a running application answered {error:?}: {owned:?}"
                );
            }
        }
        let ran = [
            "org.freedesktop.DBus.Error.Spawn.ChildExited",
            "org.freedesktop.DBus.Error.Spawn.ChildSignaled",
            "org.freedesktop.DBus.Error.Spawn.Failed",
            "org.freedesktop.DBus.Error.UnknownMethod",
            "org.freedesktop.DBus.Error.AccessDenied",
            "org.freedesktop.DBus.Error.NoReply",
            "org.freedesktop.DBus.Error.Disconnected",
            "org.gtk.Application.Error.Failed",
        ];
        for error in ran
            .into_iter()
            .flat_map(forms)
            .chain([zbus::Error::InvalidReply])
        {
            let outcome = classify(error.clone(), false);
            assert!(
                matches!(outcome, ActivationError::Unknown(_)),
                "{error:?}: {outcome:?}"
            );
        }
    }

    /// The conversion of an error reply gives the bus's own names as
    /// `fdo::Error` and every other name as `MethodError`: the two forms
    /// [`bus_started_nothing`] reads.
    #[test]
    fn an_error_reply_converts_to_one_of_the_two_forms_read() {
        let known = zbus::Error::from(reply("org.freedesktop.DBus.Error.ServiceUnknown"));
        assert!(
            matches!(&known, zbus::Error::FDO(error) if matches!(**error, fdo::Error::ServiceUnknown(_))),
            "{known:?}"
        );
        let other = zbus::Error::from(reply("org.freedesktop.systemd1.NoSuchUnit"));
        assert!(matches!(other, zbus::Error::MethodError(..)), "{other:?}");
    }

    /// Against the session bus itself: a name it has no service for is
    /// `NotStarted`. Needs a session bus; run with `--ignored`.
    #[tokio::test]
    #[ignore = "calls the session bus"]
    async fn the_bus_refuses_a_name_it_cannot_start() {
        let session = Session::connect().await.unwrap();
        let outcome = activate(
            &session,
            "io.scopecreep.sesame.NoSuchApplication",
            Activation::Activate,
            None,
        )
        .await;
        assert!(
            matches!(outcome, Err(ActivationError::NotStarted(_))),
            "{outcome:?}"
        );
    }
}
