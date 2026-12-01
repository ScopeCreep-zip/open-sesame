//! `OverlayCmd` processing: each command's view and activation change.

use smithay_client_toolkit::shell::wlr_layer::KeyboardInteractivity;
use wayland_client::QueueHandle;

use super::app::{OverlayApp, View};
use super::poll::Activation;
use super::{OverlayCmd, OverlayEvent, PickerView};

impl OverlayApp {
    pub fn process_command(&mut self, cmd: OverlayCmd, qh: &QueueHandle<Self>) {
        match cmd {
            OverlayCmd::ShowBorder => {
                self.activation = Activation::now();
                self.view = View::Border;
                self.needs_redraw = true;
                self.set_keyboard_interactivity(KeyboardInteractivity::Exclusive);
            }
            OverlayCmd::ShowPicker(view) => self.show_picker(view),
            OverlayCmd::Hide => {
                self.hide();
                self.render_frame();
            }
            OverlayCmd::HideAndSync => {
                self.hide();
                self.render_frame();
                self.send_event(OverlayEvent::SurfaceUnmapped);
            }
            OverlayCmd::ShowLaunching(view) => {
                self.activation.input();
                self.show(View::Launching(view));
            }
            OverlayCmd::ShowLaunchError { message } => self.show(View::LaunchError(message)),
            OverlayCmd::ShowUnlockPrompt {
                profile,
                password_len,
                error,
            } => self.show(View::UnlockPrompt {
                profile,
                password_len,
                error,
            }),
            OverlayCmd::ShowUnlockProgress { message } => self.show(View::UnlockProgress(message)),
            OverlayCmd::ResetGrace => self.activation.restart(),
            OverlayCmd::ConfirmKeyboardInput => self.activation.confirm_ipc(),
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
    /// activation when none runs and rearms the release it reports; a
    /// picker replacing one shown is input (a key, a move, a search), which
    /// neither rearms the release, so a release already reported cannot
    /// commit again, nor lets an IPC keyboard's idle timeout dismiss.
    fn show_picker(&mut self, view: PickerView) {
        if matches!(self.view, View::Picker(_)) {
            self.activation.input();
            self.view = View::Picker(view);
            self.needs_redraw = true;
            return;
        }
        if !self.activation.started() {
            self.activation = Activation::now();
        }
        self.activation.rearm();
        self.show(View::Picker(view));
    }
}
