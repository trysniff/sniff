use clap::Args;
use sniff::benchmark::{
    FrozenSourceExposureInputs, SourceExposureLedger, derive_frozen_source_exposure_ledger,
    read_source_exposure_ledger, validate_frozen_source_exposure_ledger,
    write_source_exposure_ledger_new,
};
use std::error::Error;
use std::path::PathBuf;

#[derive(Debug, Args)]
pub struct SourceExposureArgs {
    pub artifact_root: PathBuf,
    pub frame: PathBuf,
    pub exclusions: PathBuf,
    pub selection: PathBuf,
    pub pilot_assignments: PathBuf,
    pub ledger: PathBuf,
}

impl SourceExposureArgs {
    fn inputs(&self) -> FrozenSourceExposureInputs<'_> {
        FrozenSourceExposureInputs {
            artifact_root: &self.artifact_root,
            frame: &self.frame,
            exclusions: &self.exclusions,
            selection: &self.selection,
            pilot_assignments: &self.pilot_assignments,
        }
    }
}

pub fn derive(args: SourceExposureArgs) -> Result<(), Box<dyn Error>> {
    let ledger =
        derive_frozen_source_exposure_ledger(&args.inputs()).map_err(super::invalid_data)?;
    write_source_exposure_ledger_new(&args.ledger, &ledger).map_err(super::invalid_data)?;
    print_summary(&ledger);
    eprintln!("Ledger written to {}", args.ledger.display());
    Ok(())
}

pub fn validate(args: SourceExposureArgs) -> Result<(), Box<dyn Error>> {
    let ledger = read_source_exposure_ledger(&args.ledger).map_err(super::invalid_data)?;
    validate_frozen_source_exposure_ledger(&args.inputs(), &ledger).map_err(super::invalid_data)?;
    print_summary(&ledger);
    eprintln!("Ledger original-exclusion replay validated");
    Ok(())
}

fn print_summary(ledger: &SourceExposureLedger) {
    eprintln!(
        "Source-exposure base ledger (not admission or historical proof)\nPrior memberships: {}\nExcluded names: {}\nExcluded pilot methods: {}\nPublication qualified: {}\nLedger SHA-256: {}",
        ledger.prior_memberships.len(),
        ledger.excluded_repositories.len(),
        ledger.excluded_pilot_method_ids.len(),
        ledger.publication_qualified,
        ledger.ledger_sha256,
    );
}
