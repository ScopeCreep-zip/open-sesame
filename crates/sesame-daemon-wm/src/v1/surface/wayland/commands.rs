//! `OverlayCmd` processing: each command's view and activation change.

use wayland_client::QueueHandle;

use super::app::{OverlayApp, View};
use super::poll::Activation;
use super::{OverlayCmd, OverlayEvent, PickerView};

impl OverlayApp {
    pub fn process_command(&mut self, cmd: OverlayCmd, qh: &QueueHandle<Self>) {
        match cmd {
            OverlayCmd::ShowBorder => {
                self.activation = Activation::now();
                self.show(View::Border, qh);
            }
            OverlayCmd::ShowPicker(view) => self.show_picker(view, qh),
            OverlayCmd::Hide => self.hide(),
            OverlayCmd::HideAndSync => {
                self.hide();
                self.send_event(OverlayEvent::SurfaceUnmapped);
            }
            OverlayCmd::ShowLaunching(view) => self.show(View::Launching(view), qh),
            OverlayCmd::ShowLaunchError { message } => {
                self.show(View::LaunchError(message), qh);
            }
            OverlayCmd::ShowUnlockPrompt {
                profile,
                password_len,
                error,
            } => self.show(
                View::UnlockPrompt {
                    profile,
                    password_len,
                    error,
                },
                qh,
            ),
            OverlayCmd::ShowUnlockProgress { message } => {
                self.show(View::UnlockProgress(message), qh);
            }
            OverlayCmd::ActivationToken { reply } => self.request_activation_token(qh, reply),
            OverlayCmd::Reconfigure {
                theme,
                columns,
                reply,
            } => {
                self.theme = *theme;
                self.columns = columns;
                self.needs_redraw = true;
                // The renderer now holds both settings. A closed receiver
                // means the daemon abandoned the attempt and restarts.
                if let Some(reply) = reply {
                    let _ = reply.send(Ok(()));
                }
            }
            OverlayCmd::Quit => self.running = false,
        }
    }

    /// Show the picker `view`. The first picker of an activation (from the
    /// armed overlay, or straight from Hidden in launcher mode) starts the
    /// activation when none runs; a picker replacing one shown redraws.
    fn show_picker(&mut self, view: PickerView, qh: &QueueHandle<Self>) {
        if !self.activation.started() {
            self.activation = Activation::now();
        }
        self.show(View::Picker(view), qh);
    }
}
