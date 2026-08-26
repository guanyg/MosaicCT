package ZKP;

import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import org.bouncycastle.math.ec.ECCurve;
import org.junit.Before;
import org.junit.Test;

import commitment.BouncyCommitment;
import commitment.Commitment;
import commitment.Commiter;
import config.BouncyKey;
import config.CommiterConfig;
import ringct.BulletCT;
import ringct.MosaicCT_sp;
import structure.VectorP;
import utils.MsmConfig;
import utils.ProtocolSizeMetrics;
import zkp.TestConstants;

/**
 * Does the multi-scalar-multiplication primitive explain why the Java-measured
 * and Rust-measured speedups of MosaicCT_sp over BulletCT disagree?
 *
 * <p><b>The disagreement.</b> The manuscript's Java grid (BN-128 / BouncyCastle,
 * single thread, {@code N ∈ {32..512}}, {@code K = J = N/16}, {@code β = 64})
 * reports MosaicCT_sp cutting BulletCT's prove time by 13.85 %–14.96 % and its verify
 * time by 39.73 %–42.36 %. The Rust tree, running the *same two protocols* on
 * Ristretto255, reports −33.2 %…−37.5 % prove and −26.4 %…−37.0 % verify — the
 * prove advantage roughly 2.4× larger, the verify advantage smaller.
 *
 * <p><b>The hypothesis.</b> Rust uses Pippenger where this tree multiplies one
 * term at a time, and that does not rescale the two sides of a proof equally:
 * this protocol's verifier is essentially one huge multi-exponentiation, while
 * its prover is many medium ones interleaved with per-element base folding that
 * no MSM can batch. Measured in Rust, switching naive → Pippenger sped the
 * verifier 3.6–4.5× but the prover only ~1.9×.
 *
 * <p><b>The prediction this test checks.</b> Turning {@link MsmConfig} on here
 * should (a) speed verification by clearly more than it speeds proving, and
 * therefore (b) move the Java reductions toward the Rust ones — verify advantage
 * shrinking from ~41 %, prove advantage growing from ~14 %. If instead both sides
 * speed up by the same factor and the reductions barely move, the primitive is
 * *not* the explanation and the divergence has to be sought elsewhere (the
 * padding and materialized-bases differences are the next candidates).
 *
 * <p>Note this is interleaved wNAF, not Pippenger — it shares one doubling chain
 * across terms but does not use the bucket method — so it probes the mechanism
 * rather than reproducing Rust's primitive. It also picks up BouncyCastle's lazy
 * normalization, which the term-by-term fold pays and this does not; the two
 * cannot be separated by this experiment.
 *
 * <p>This is a measurement, not a unit test, but it is deliberately <em>not</em>
 * {@code @Ignore}d — so that the documented {@code -Dtest=} command below works.
 * Its default grid is therefore small ({@code N ∈ {32,64}}, 3 rounds) so that a
 * plain {@code mvn test} stays bearable; the manuscript's grid has to be asked
 * for. Run {@link VectorPMsmEquivalenceTest} first — these numbers mean nothing
 * if the MSM path does not compute the same points.
 *
 * <pre>
 * mvn -f impl/java-singleprover/pom.xml test -Dtest=VectorPMsmEquivalenceTest
 * mvn -f impl/java-singleprover/pom.xml test -Dtest=MsmPrimitiveExperimentTest \
 *     -Dmosaicct.msmRings=32,64,128,256,512 -Dmosaicct.msmIterations=9 \
 *     -Dmosaicct.msmWarmups=3 -Dmosaicct.msmCsv=analysis/msm_primitive_java.csv
 * </pre>
 *
 * <p>Budget the full grid generously: Java BulletCT proving takes ~36 s at
 * {@code N=512}, and this runs four passes (two schemes × two primitives) per
 * ring size.
 *
 * See {@code analysis/CROSS-LANGUAGE-BULLETCT.md} for the Rust side.
 */
public class MsmPrimitiveExperimentTest {

	/** From MP_RingCT.tex, the experiments section. */
	private static final double JAVA_PROVE_REDUCTION_MEAN_PCT = 14.37;
	private static final double JAVA_VERIFY_REDUCTION_MEAN_PCT = 41.07;
	/** From analysis/cross_language_mosaicct.csv (15 rounds, single-threaded). */
	private static final String RUST_PROVE_REDUCTION_RANGE_PCT = "33.2..37.5";
	private static final String RUST_VERIFY_REDUCTION_RANGE_PCT = "26.4..37.0";

	private final int iterations = Integer.getInteger("mosaicct.msmIterations", 3);
	private final int warmups = Integer.getInteger("mosaicct.msmWarmups", 1);
	private final int beta = Integer.getInteger("mosaicct.msmBeta", 64);
	private final Random valuesRandom = new Random(100);

	private Commiter commiter;
	private ECCurve curve;
	private BigInteger q;

	@Before
	public void init() {
		CommiterConfig.getInstance().init(new BouncyKey("bn128"));
		this.commiter = CommiterConfig.getInstance().getCommiter();
		BigInteger order = CommiterConfig.getInstance().getKey().getN();
		this.q = CommiterConfig.getInstance().getKey().getQ();
		this.curve = new ECCurve.Fp(this.q, BigInteger.ZERO, BigInteger.valueOf(3), order, null);
	}

	@Test
	public void compareMsmPrimitiveAcrossSchemes() {
		List<Integer> ringSizes = ringSizes();
		if (this.iterations < 1 || this.warmups < 0) {
			throw new IllegalArgumentException("iterations must be >= 1 and warmups >= 0");
		}

		System.out.printf(
				"CONFIG|experiment=msm_primitive_java|rings=%s|K=J=N/16|beta=%d|warmups=%d|measured_rounds=%d%n",
				ringSizes.stream().map(String::valueOf).collect(Collectors.joining(",")),
				this.beta, this.warmups, this.iterations);
		System.out.printf(
				"REFERENCE|java_prove_reduction_pct=%.2f|java_verify_reduction_pct=%.2f"
						+ "|rust_prove_reduction_pct=%s|rust_verify_reduction_pct=%s%n",
				JAVA_PROVE_REDUCTION_MEAN_PCT, JAVA_VERIFY_REDUCTION_MEAN_PCT,
				RUST_PROVE_REDUCTION_RANGE_PCT, RUST_VERIFY_REDUCTION_RANGE_PCT);

		StringBuilder csv = new StringBuilder(
				"N,K,J,beta,warmups,measured_rounds,"
						+ "bullet_naive_prove_ms,bullet_naive_verify_ms,"
						+ "bullet_msm_prove_ms,bullet_msm_verify_ms,"
						+ "mosaicct_sp_naive_prove_ms,mosaicct_sp_naive_verify_ms,"
						+ "mosaicct_sp_msm_prove_ms,mosaicct_sp_msm_verify_ms,"
						+ "bullet_prove_speedup,bullet_verify_speedup,"
						+ "mosaicct_sp_prove_speedup,mosaicct_sp_verify_speedup,"
						+ "naive_prove_reduction_pct,naive_verify_reduction_pct,"
						+ "msm_prove_reduction_pct,msm_verify_reduction_pct,"
						+ "bullet_transaction_bytes\n");

		for (int ringSize : ringSizes) {
			int sourceCount = Math.max(1, ringSize / 16);
			int targetCount = sourceCount;
			if (sourceCount > ringSize) {
				throw new IllegalArgumentException("sourceCount must be <= ringSize");
			}

			Fixture fixture = new Fixture(ringSize, sourceCount, targetCount, this.beta);

			Timing bulletNaive = measure(fixture, Scheme.BULLETCT, false);
			Timing bulletMsm = measure(fixture, Scheme.BULLETCT, true);
			Timing mosaicSpNaive = measure(fixture, Scheme.MOSAICCT_SP, false);
			Timing mosaicSpMsm = measure(fixture, Scheme.MOSAICCT_SP, true);

			double naiveProveReduction = reduction(bulletNaive.prove, mosaicSpNaive.prove);
			double naiveVerifyReduction = reduction(bulletNaive.verify, mosaicSpNaive.verify);
			double msmProveReduction = reduction(bulletMsm.prove, mosaicSpMsm.prove);
			double msmVerifyReduction = reduction(bulletMsm.verify, mosaicSpMsm.verify);

			int transactionBytes = ProtocolSizeMetrics.bulletCtTransactionNormalizedBytes(
					ringSize, sourceCount, targetCount, this.beta);

			csv.append(String.format(
					"%d,%d,%d,%d,%d,%d,"
							+ "%.4f,%.4f,%.4f,%.4f,%.4f,%.4f,%.4f,%.4f,"
							+ "%.4f,%.4f,%.4f,%.4f,"
							+ "%.3f,%.3f,%.3f,%.3f,%d\n",
					ringSize, sourceCount, targetCount, this.beta, this.warmups, this.iterations,
					bulletNaive.prove, bulletNaive.verify, bulletMsm.prove, bulletMsm.verify,
					mosaicSpNaive.prove, mosaicSpNaive.verify, mosaicSpMsm.prove, mosaicSpMsm.verify,
					bulletNaive.prove / bulletMsm.prove, bulletNaive.verify / bulletMsm.verify,
					mosaicSpNaive.prove / mosaicSpMsm.prove, mosaicSpNaive.verify / mosaicSpMsm.verify,
					naiveProveReduction, naiveVerifyReduction,
					msmProveReduction, msmVerifyReduction,
					transactionBytes));

			System.out.printf(
					"RESULT|N=%d|K=%d|J=%d|BulletCT naive %.2f/%.2f ms -> msm %.2f/%.2f ms "
							+ "(prove %.2fx, verify %.2fx)%n",
					ringSize, sourceCount, targetCount,
					bulletNaive.prove, bulletNaive.verify, bulletMsm.prove, bulletMsm.verify,
					bulletNaive.prove / bulletMsm.prove, bulletNaive.verify / bulletMsm.verify);
			System.out.printf(
					"RESULT|N=%d|K=%d|J=%d|MosaicCT_sp  naive %.2f/%.2f ms -> msm %.2f/%.2f ms "
							+ "(prove %.2fx, verify %.2fx)%n",
					ringSize, sourceCount, targetCount,
					mosaicSpNaive.prove, mosaicSpNaive.verify, mosaicSpMsm.prove, mosaicSpMsm.verify,
					mosaicSpNaive.prove / mosaicSpMsm.prove, mosaicSpNaive.verify / mosaicSpMsm.verify);
			System.out.printf(
					"RESULT|N=%d|K=%d|J=%d|MosaicCT_sp vs BulletCT: naive prove %.2f%% verify %.2f%% "
							+ "-> msm prove %.2f%% verify %.2f%%%n",
					ringSize, sourceCount, targetCount,
					naiveProveReduction, naiveVerifyReduction,
					msmProveReduction, msmVerifyReduction);
			System.out.flush();
		}

		writeCsv(csv.toString());
	}

	/**
	 * Median milliseconds over the measured rounds, mirroring the manuscript's
	 * "discard warm-ups, report the median" methodology.
	 */
	private Timing measure(Fixture fixture, Scheme scheme, boolean msm) {
		boolean previous = MsmConfig.setEnabled(msm);
		try {
			List<Double> prove = new ArrayList<>();
			List<Double> verify = new ArrayList<>();

			for (int round = 0; round < this.warmups + this.iterations; round++) {
				long proveStart = System.nanoTime();
				Verification proof = scheme == Scheme.BULLETCT
						? fixture.proveBulletCt()
						: fixture.proveMosaicCtSp();
				long proveEnd = System.nanoTime();

				long verifyStart = System.nanoTime();
				boolean accepted = proof.verify();
				long verifyEnd = System.nanoTime();
				assertTrue(
						scheme + " must verify with msm=" + msm,
						accepted);

				if (round >= this.warmups) {
					prove.add((proveEnd - proveStart) / TestConstants.NANO_TO_MILLIS);
					verify.add((verifyEnd - verifyStart) / TestConstants.NANO_TO_MILLIS);
				}
			}

			return new Timing(median(prove), median(verify));
		} finally {
			MsmConfig.setEnabled(previous);
		}
	}

	private static double reduction(double baseline, double ours) {
		return (baseline - ours) / baseline * 100.0;
	}

	private static double median(List<Double> samples) {
		if (samples.isEmpty()) {
			throw new IllegalArgumentException("at least one sample is required");
		}
		List<Double> sorted = new ArrayList<>(samples);
		sorted.sort(Double::compareTo);
		int middle = sorted.size() / 2;
		return sorted.size() % 2 == 0
				? (sorted.get(middle - 1) + sorted.get(middle)) / 2.0
				: sorted.get(middle);
	}

	private List<Integer> ringSizes() {
		String configured = System.getProperty("mosaicct.msmRings", "32,64");
		List<Integer> sizes = new ArrayList<>();
		for (String part : configured.split(",")) {
			String trimmed = part.trim();
			if (!trimmed.isEmpty()) {
				sizes.add(Integer.parseInt(trimmed));
			}
		}
		if (sizes.isEmpty()) {
			throw new IllegalArgumentException("at least one ring size must be configured");
		}
		return sizes;
	}

	private void writeCsv(String csv) {
		String configured = System.getProperty("mosaicct.msmCsv");
		if (configured == null || configured.trim().isEmpty()) {
			System.out.println("RESULT_FILE|<not written: set -Dmosaicct.msmCsv=path>");
			return;
		}
		Path path = Paths.get(configured);
		try {
			Path parent = path.getParent();
			if (parent != null) {
				Files.createDirectories(parent);
			}
			Files.write(path, csv.getBytes(StandardCharsets.UTF_8));
		} catch (IOException e) {
			throw new UncheckedIOException(e);
		}
		System.out.printf("RESULT_FILE|%s%n", path.toAbsolutePath());
	}

	private enum Scheme {
		BULLETCT, MOSAICCT_SP
	}

	private static final class Timing {
		private final double prove;
		private final double verify;

		private Timing(double prove, double verify) {
			this.prove = prove;
			this.verify = verify;
		}
	}

	@FunctionalInterface
	private interface Verification {
		boolean verify();
	}

	/**
	 * One transaction plus the generator vectors, built once per ring size and
	 * shared by all four measurement passes so the primitives are compared on
	 * identical inputs. Construction mirrors
	 * {@code FairComparisonBenchmarkTest.transaction}.
	 */
	private final class Fixture {
		private final int ringSize;
		private final int sourceCount;
		private final int targetCount;
		private final int beta;

		private final VectorP g;
		private final VectorP h;
		private final VectorP tagG;
		private final VectorP tagH;
		private final VectorP mosaicSpRingG;
		private final VectorP mosaicSpRangeG;

		private final List<Integer> selectedIndices;
		private final List<BigInteger> secretKeys;
		private final List<Commitment> publicKeys;
		private final List<Commitment> selectedTags;
		private final List<Commitment> ringAmounts;
		private final List<Commitment> targetAmounts;
		private final List<BigInteger> targetValues;
		private final List<BigInteger> selectedBlindings;
		private final List<BigInteger> targetBlindings;
		private final List<BigInteger> selectionAndRangeBits;

		private Fixture(int ringSize, int sourceCount, int targetCount, int beta) {
			this.ringSize = ringSize;
			this.sourceCount = sourceCount;
			this.targetCount = targetCount;
			this.beta = beta;

			int rangeDimension = targetCount * beta;
			this.g = generators(ringSize + rangeDimension, "msm-g");
			this.h = generators(ringSize + rangeDimension, "msm-h");
			this.tagG = generators(sourceCount, "msm-tag-g");
			this.tagH = generators(sourceCount, "msm-tag-h");
			this.mosaicSpRingG = this.g.subVector(0, ringSize);
			this.mosaicSpRangeG = this.g.subVector(ringSize, this.g.size());
			this.selectedIndices = IntStream.range(0, sourceCount).boxed()
					.collect(Collectors.toList());

			this.secretKeys = IntStream.range(0, ringSize)
					.mapToObj(i -> commiter.rand()).collect(Collectors.toList());
			this.publicKeys = this.secretKeys.stream().map(commiter::mulG)
					.collect(Collectors.toList());
			List<Commitment> allTags = this.secretKeys.stream().map(commiter::mulTag)
					.collect(Collectors.toList());
			this.selectedTags = this.selectedIndices.stream().map(allTags::get)
					.collect(Collectors.toList());

			int valueBits = Math.min(beta, 16);
			int valueBound = 1 << valueBits;
			List<BigInteger> ringValues = IntStream.range(0, ringSize)
					.mapToObj(i -> BigInteger.valueOf(valuesRandom.nextInt(valueBound)))
					.collect(Collectors.toList());
			List<BigInteger> ringBlindings = IntStream.range(0, ringSize)
					.mapToObj(i -> commiter.rand()).collect(Collectors.toList());
			this.targetValues = IntStream.range(0, targetCount)
					.mapToObj(i -> BigInteger.valueOf(valuesRandom.nextInt(valueBound)))
					.collect(Collectors.toList());
			this.targetBlindings = IntStream.range(0, targetCount)
					.mapToObj(i -> commiter.rand()).collect(Collectors.toList());

			BigInteger targetSum = this.targetValues.stream()
					.reduce(BigInteger.ZERO, BigInteger::add);
			BigInteger average = targetSum.divide(BigInteger.valueOf(sourceCount));
			for (int k = 0; k < sourceCount; k++) {
				BigInteger sourceValue = k == sourceCount - 1
						? targetSum.subtract(average.multiply(BigInteger.valueOf(sourceCount - 1)))
						: average;
				ringValues.set(this.selectedIndices.get(k), sourceValue);
			}

			this.ringAmounts = IntStream.range(0, ringSize)
					.mapToObj(i -> commiter.commitToA(ringValues.get(i), ringBlindings.get(i)))
					.collect(Collectors.toList());
			this.targetAmounts = IntStream.range(0, targetCount)
					.mapToObj(i -> commiter.commitToA(
							this.targetValues.get(i), this.targetBlindings.get(i)))
					.collect(Collectors.toList());
			this.selectedBlindings = this.selectedIndices.stream()
					.map(ringBlindings::get).collect(Collectors.toList());

			List<BigInteger> bits = new ArrayList<>();
			for (int i = 0; i < ringSize; i++) {
				bits.add(this.selectedIndices.contains(i) ? BigInteger.ONE : BigInteger.ZERO);
			}
			for (BigInteger targetValue : this.targetValues) {
				for (int bit = 0; bit < beta; bit++) {
					bits.add(targetValue.testBit(bit) ? BigInteger.ONE : BigInteger.ZERO);
				}
			}
			this.selectionAndRangeBits = bits;
		}

		private Verification proveBulletCt() {
			BulletCT proof = new BulletCT(this.g, this.h, this.tagG, this.tagH,
					this.sourceCount, this.targetCount, this.beta,
					this.publicKeys, this.selectedTags, this.ringAmounts, this.targetAmounts,
					this.secretKeys, this.selectedIndices, this.selectionAndRangeBits,
					this.selectedBlindings, this.targetBlindings);
			return proof::verify;
		}

		private Verification proveMosaicCtSp() {
			MosaicCT_sp proof = new MosaicCT_sp(this.mosaicSpRingG, this.tagG, this.tagH,
					this.mosaicSpRangeG,
					this.publicKeys, this.selectedTags, this.ringAmounts, this.targetAmounts,
					this.secretKeys, this.selectedIndices, this.targetValues,
					this.selectedBlindings, this.targetBlindings, this.beta);
			return proof::verify;
		}
	}

	private VectorP generators(int size, String domain) {
		return VectorP.from(IntStream.range(0, size)
				.mapToObj(i -> new BouncyCommitment(BouncyKey.mapIntoBN128(
						BigInteger.valueOf(("MsmPrimitive/" + domain + "/" + i).hashCode()),
						this.curve, this.q)))
				.collect(Collectors.toList()));
	}
}
