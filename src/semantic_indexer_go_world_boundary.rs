#[derive(Clone, Copy)]
pub(super) struct WorldInputClaims<'a> {
    pub(super) runtime: Option<&'a str>,
    pub(super) source: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub(super) enum SourceRoot {
    Original,
    Staged,
}

pub(super) fn verify<'a>(
    plans: impl IntoIterator<Item = WorldInputClaims<'a>>,
    bound_source: &str,
    mut observe_runtime: impl FnMut() -> Result<String, String>,
    mut observe_source: impl FnMut(SourceRoot) -> Result<String, String>,
) -> Result<(), String> {
    // Reuse bytes only within this boundary, never across compiler execution.
    let (mut runtime, mut original, mut staged) = (None, None, None);
    for plan in plans {
        if let Some(expected) = plan.runtime {
            let actual = observe_once(&mut runtime, &mut observe_runtime)?;
            require_discovery_commitment("compiler runtime", expected, actual)?;
        }
        if let Some(expected) = plan.source {
            require_discovery_commitment("source snapshot", expected, bound_source)?;
            let actual = observe_once(&mut original, || observe_source(SourceRoot::Original))?;
            require_discovery_commitment("source snapshot", expected, actual)?;
            let actual = observe_once(&mut staged, || observe_source(SourceRoot::Staged))?;
            require_discovery_commitment("source snapshot", expected, actual)?;
        }
    }
    Ok(())
}

fn observe_once(
    slot: &mut Option<String>,
    observe: impl FnOnce() -> Result<String, String>,
) -> Result<&str, String> {
    match slot {
        Some(value) => Ok(value),
        None => Ok(slot.insert(observe()?)),
    }
}

pub(crate) fn require_discovery_commitment(
    kind: &str,
    expected: &str,
    actual: &str,
) -> Result<(), String> {
    if expected != actual {
        return Err(format!(
            "Go {kind} changed between project discovery and qualified execution"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNBOUND: WorldInputClaims<'_> = WorldInputClaims {
        runtime: None,
        source: None,
    };
    const BOUND: WorldInputClaims<'_> = WorldInputClaims {
        runtime: Some("runtime"),
        source: Some("source"),
    };

    #[test]
    fn final_boundary_reads_each_requested_input_once() {
        let mut reads = [0; 3];
        let (runtime_reads, source_reads) = reads.split_at_mut(1);
        verify(
            [UNBOUND].into_iter().chain([BOUND; 240]),
            "source",
            || {
                runtime_reads[0] += 1;
                Ok("runtime".into())
            },
            |root| {
                source_reads[match root {
                    SourceRoot::Original => 0,
                    SourceRoot::Staged => 1,
                }] += 1;
                Ok("source".into())
            },
        )
        .unwrap();
        assert_eq!(reads, [1, 1, 1]);
    }

    #[test]
    fn later_world_cannot_skip_conflicting_commitments() {
        for (changed, expected) in [
            (
                WorldInputClaims {
                    runtime: Some("other"),
                    ..BOUND
                },
                "compiler runtime",
            ),
            (
                WorldInputClaims {
                    source: Some("other"),
                    ..BOUND
                },
                "source snapshot",
            ),
        ] {
            let error = verify(
                [BOUND, UNBOUND, changed],
                "source",
                || Ok("runtime".into()),
                |_| Ok("source".into()),
            )
            .unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn separate_boundaries_detect_mutation_of_either_root() {
        let run = |mutated| {
            verify(
                [BOUND, BOUND],
                "source",
                || Ok("runtime".into()),
                |root| {
                    Ok(if mutated == Some(matches!(root, SourceRoot::Staged)) {
                        "mutated"
                    } else {
                        "source"
                    }
                    .into())
                },
            )
        };
        for root in [false, true] {
            run(None).unwrap();
            assert!(run(Some(root)).unwrap_err().contains("source snapshot"));
        }
    }

    #[test]
    fn legacy_only_boundary_does_not_request_unbound_observations() {
        verify(
            [UNBOUND],
            "unused",
            || panic!("unbound runtime"),
            |_| panic!("unbound source"),
        )
        .unwrap();
    }

    #[test]
    fn observation_failure_does_not_authorize_a_world() {
        let error = verify(
            [BOUND, BOUND],
            "source",
            || Err("could not read the runtime".into()),
            |_| panic!("runtime read failed"),
        )
        .unwrap_err();
        assert_eq!(error, "could not read the runtime");
    }
}
