use p3_air::{Air, AirBuilder, BaseAir};
use p3_matrix::Matrix;
use p3_field::AbstractField;

/// Plonky3 AIR representation of our Telemetry execution trace.
///
/// Row structure (3 columns): [`pid`, `event_type`, `value`]
///
/// Event types:
///   0 = Padding (must appear only at trace tail)
///   1 = Malloc  (value = bytes allocated)
///   2 = Free    (value = 0)
///   3 = TCP Send (value = payload size)
///   4 = Block I/O (value = block size)
#[derive(Clone)]
pub struct TelemetryAir;

impl<F> BaseAir<F> for TelemetryAir {
    fn width(&self) -> usize {
        3
    }
}

impl<AB: AirBuilder> Air<AB> for TelemetryAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();

        let local = main.row_slice(0);
        let next  = main.row_slice(1);

        let local_pid   = local[0].clone();
        let local_type  = local[1].clone();
        let local_val   = local[2].clone();
        let next_type   = next[1].clone();
        let next_pid    = next[0].clone();

        // ── Constraint 1: Event type ∈ {0, 1, 2, 3, 4} ──────────────────────
        // Polynomial: t·(t−1)·(t−2)·(t−3)·(t−4) = 0
        let t = local_type.clone();
        let c1 = AB::Expr::from(AB::F::from_canonical_u16(1));
        let c2 = AB::Expr::from(AB::F::from_canonical_u16(2));
        let c3 = AB::Expr::from(AB::F::from_canonical_u16(3));
        let c4 = AB::Expr::from(AB::F::from_canonical_u16(4));
        let valid_type = t.clone()
            * (t.clone() - c1.clone())
            * (t.clone() - c2.clone())
            * (t.clone() - c3.clone())
            * (t.clone() - c4.clone());
        builder.assert_zero(valid_type);

        // ── Constraint 2: Padding monotonicity ───────────────────────────────
        // Once event_type hits 0 (padding), ALL subsequent rows must also be 0.
        // Formula: Selector(local_type) * next_type = 0
        // where Selector(t) is 0 if t ∈ {1,2,3,4} and strictly non-zero if t=0.
        // Long product: (t-1)(t-2)(t-3)(t-4)
        //   • t=1,2,3,4 → Product=0, next_type unconstrained
        //   • t=0       → Product=24, so 24 * next_type = 0 => next_type forced to 0
        let sel_is_padding = (t.clone() - c1.clone())
            * (t.clone() - c2.clone())
            * (t.clone() - c3.clone())
            * (t.clone() - c4.clone());
        
        // Transition constraints: only apply if there is a 'next' row
        builder.when_transition().assert_zero(sel_is_padding.clone() * next_type.clone());
        builder.when_transition().assert_zero(next_type.clone() * (next_pid - local_pid));


        // ── Constraint 4: Value structural mapping ───────────────────────────
        // selector for non-malloc rows (t-1). If t=1, product is 0. 
        // If t!=1, product is non-zero, forcing value to zero? 
        // Wait, the previous logic: sel_not_malloc * local_val.
        // If t=1 (malloc), product is 0, local_val unconstrained.
        // If t=0,2,3,4, product is non-zero, local_val must be 0? 
        // NO, types 2,3,4 have values! Only type 0 (padding) must have value 0.
        // Correct Constraint 4: If local_type == 0, then local_val must be 0.
        // Polynomial: (t-1)(t-2)(t-3)(t-4) * local_val = 0
        //   • t=1,2,3,4 → 0 * local_val = 0 (OK)
        //   • t=0       → 24 * local_val = 0 => local_val = 0 (Padding check)
        builder.assert_zero(sel_is_padding * local_val);
    }
}
