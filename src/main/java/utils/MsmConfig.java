package utils;

/**
 * Switch for the multi-scalar-multiplication primitive used by
 * {@link structure.VectorP#mulBAndSum(structure.VectorB)}.
 *
 * <p>Off by default, so every existing measurement keeps the artifact's own
 * term-by-term arithmetic. Turned on, {@code VectorP} evaluates a whole
 * multi-exponentiation with BouncyCastle's interleaved wNAF
 * ({@code ECAlgorithms.sumOfMultiplies}) instead of one
 * {@code ECPoint.multiply} per term.
 *
 * <p><b>Why this exists.</b> The Rust tree measured that switching a naive fold
 * for Pippenger speeds this protocol's <em>verifier</em> by 3.6–4.5× but its
 * <em>prover</em> by only ~1.9×, because the verifier is one very large
 * multi-exponentiation while the prover is many medium ones interleaved with
 * per-element base folding that no MSM can batch. If that asymmetry is what
 * makes the Java-measured and Rust-measured speedups disagree, then enabling
 * this here must shrink MosaicCT_sp's verify-side advantage over BulletCT and grow
 * its prove-side advantage. {@code MsmPrimitiveExperimentTest} runs exactly that
 * test. See {@code analysis/CROSS-LANGUAGE-BULLETCT.md}.
 *
 * <p>Interleaved wNAF is not Pippenger — it shares one doubling chain across all
 * terms but does not use the bucket method — so it probes the mechanism rather
 * than reproducing the Rust primitive exactly.
 *
 * <p>Initial state comes from the {@code mosaicct.msm} system property, and can
 * be flipped at runtime by a benchmark that wants both numbers from one JVM.
 */
public final class MsmConfig {

	private static volatile boolean enabled = Boolean.getBoolean("mosaicct.msm");

	private MsmConfig() {
	}

	public static boolean isEnabled() {
		return enabled;
	}

	/**
	 * @return the previous setting, so a caller can restore it
	 */
	public static boolean setEnabled(boolean value) {
		boolean previous = enabled;
		enabled = value;
		return previous;
	}
}

