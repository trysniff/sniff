#[derive(Default)]
pub(crate) struct MethodBudget {
    maximum: Option<usize>,
    admitted: usize,
    exceeded: bool,
}

impl MethodBudget {
    pub fn new(maximum: Option<usize>) -> Self {
        Self {
            maximum,
            ..Self::default()
        }
    }

    /// Call before constructing a method record or copying its source.
    pub fn allow_next(&mut self) -> bool {
        if self.maximum.is_some_and(|maximum| self.admitted >= maximum) {
            self.exceeded = true;
            return false;
        }
        self.admitted = self.admitted.saturating_add(1);
        true
    }

    pub fn is_exceeded(&self) -> bool {
        self.exceeded
    }

    pub fn finish(&self) -> Result<(), String> {
        if self.exceeded {
            Err("source method-count bound exceeded during extraction".into())
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_before_excess_record_construction_and_never_issues_a_truncated_success() {
        let mut budget = MethodBudget::new(Some(2));
        let mut constructed = 0;
        for _ in 0..100 {
            if budget.allow_next() {
                constructed += 1;
            }
        }
        assert_eq!(constructed, 2);
        assert!(budget.finish().is_err());
        let mut zero = MethodBudget::new(Some(0));
        zero.finish().unwrap();
        assert!(!zero.allow_next());
        assert!(zero.finish().is_err());
        let mut unlimited = MethodBudget::default();
        for _ in 0..100 {
            assert!(unlimited.allow_next());
        }
        unlimited.finish().unwrap();
    }
}
