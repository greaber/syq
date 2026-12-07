//! Stage a local delta through the same rooted descriptors and publication
//! path as a whole-file receiver copy.
use super::*;

impl FsOps {
    pub(super) fn fastcdc_local(
        &mut self,
        source: &RegisteredPath,
        dst: &[u8],
        copy_id: &CopyId,
        size: u64,
        condition: TargetCondition,
        replace: bool,
    ) -> Result<Option<u64>> {
        self.held_basis.take();
        let (source, metadata, target, ()) = self.prepare_local_copy(source, dst, |_| ())?;
        Self::require_not_self_copy(&target, &metadata)?;
        anyhow::ensure!(
            metadata.len() == size,
            "source size changed before delta planning"
        );
        let basis = target.root.open_regular_read(&target.relative)?;
        require_open_target(&basis, &target.label, condition)?;
        let basis_size = basis.metadata()?.len();
        let index = crate::fastcdc::Basis::read((&basis).take(basis_size))?;
        let mut plan = index.plan((&source).take(size), size)?;
        drop(index);
        if !replace && basis_size == size && plan.matches(&basis)? {
            self.held_basis = Some(HeldBasis {
                location: target.location(),
                label: target.label,
                copy_id: *copy_id,
                file: basis,
                update_check: None,
            });
            return Ok(None);
        }
        let stage = self.open_stage(&target, copy_id, StagePolicy::new(Sidecar::Stage))?;
        if !SeedAccess::new(&stage.file).admits(&basis) {
            plan.all_literals();
        }
        self.preallocate_new_partial(&stage.file, size)?;
        let literal = plan.reconstruct(&source, &basis, &stage.file, self.sparse)?;
        check_destination_writes(&stage.file, &stage.label)?;
        stages::hold(
            stages::of(self.stage_scope, &target, copy_id, false),
            &stage.relative,
            &stage.file,
            None,
            true,
            size,
        )?;
        Ok(Some(literal))
    }
}
