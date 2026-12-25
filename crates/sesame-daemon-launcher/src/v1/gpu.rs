//! The GPU a `PrefersNonDefaultGPU=true` entry runs on, chosen from
//! switcheroo-control's GPUs (`sesame_platform_linux_bus::v1::switcheroo`) as
//! cosmic-launch's `gpu::Preference::NonDefault` chooses: nothing when the
//! default GPU is discrete already, else the first discrete GPU, else the
//! first non-default one. The chosen GPU's variables join the launch's
//! environment; a single-GPU machine reports no GPUs and sets nothing.

use sesame_platform_linux_bus::v1::switcheroo::Gpu;

/// The variables that select the GPU a non-default-GPU entry runs on;
/// empty when the default GPU is the one to use.
#[must_use]
pub fn non_default_environment(gpus: &[Gpu]) -> Vec<(String, String)> {
    if gpus.iter().any(|gpu| gpu.default && gpu.discrete) {
        return Vec::new();
    }
    gpus.iter()
        .find(|gpu| gpu.discrete)
        .or_else(|| gpus.iter().find(|gpu| !gpu.default))
        .map(|gpu| gpu.environment.clone())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gpu(name: &str, default: bool, discrete: bool) -> Gpu {
        Gpu {
            name: name.into(),
            environment: vec![("GPU".into(), name.into())],
            default,
            discrete,
        }
    }

    #[test]
    fn a_discrete_gpu_is_preferred_over_another_integrated_one() {
        let gpus = [
            gpu("intel", true, false),
            gpu("amd-igpu", false, false),
            gpu("nvidia", false, true),
        ];
        assert_eq!(
            non_default_environment(&gpus),
            [("GPU".into(), "nvidia".into())]
        );
    }

    #[test]
    fn without_a_discrete_gpu_the_first_non_default_one_is_used() {
        let gpus = [gpu("intel", true, false), gpu("amd-igpu", false, false)];
        assert_eq!(
            non_default_environment(&gpus),
            [("GPU".into(), "amd-igpu".into())]
        );
    }

    #[test]
    fn a_discrete_default_or_a_single_gpu_sets_nothing() {
        let gpus = [gpu("nvidia", true, true), gpu("intel", false, false)];
        let empty: [(String, String); 0] = [];
        assert_eq!(non_default_environment(&gpus), empty);
        assert_eq!(non_default_environment(&[]), empty);
    }
}
