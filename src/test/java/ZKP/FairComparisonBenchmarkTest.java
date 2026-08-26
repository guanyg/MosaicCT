package ZKP;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.math.BigInteger;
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
import ringct.ZGSX23;
import structure.VectorP;
import utils.ProtocolSizeMetrics;
import zkp.TestConstants;

/**
 * End-to-end comparison using one transaction instance per iteration for all
 * schemes. Scheme order is rotated to reduce ordering and thermal bias.
 */
public class FairComparisonBenchmarkTest {

	// One warm-up plus three measured rotations gives each default scheme the
	// same execution-order exposure.
	private final int instances = Integer.getInteger("mosaicct.instances", 4);
	private final int warmups = Integer.getInteger("mosaicct.warmups", 1);
	private final int ringSize = Integer.getInteger("mosaicct.ringSize", 64);
	private final Random valuesRandom = new Random(100);

	private Commiter commiter;
	private ECCurve curve;
	private BigInteger q;

	@Before
	public void init() {
		if (this.warmups < 0 || this.instances <= this.warmups) {
			throw new IllegalArgumentException("mosaicct.instances must be greater than mosaicct.warmups");
		}
		if (this.ringSize < 16) {
			throw new IllegalArgumentException("mosaicct.ringSize must be at least 16");
		}
		CommiterConfig.getInstance().init(new BouncyKey("bn128"));
		this.commiter = CommiterConfig.getInstance().getCommiter();
		BigInteger order = CommiterConfig.getInstance().getKey().getN();
		this.q = CommiterConfig.getInstance().getKey().getQ();
		this.curve = new ECCurve.Fp(this.q, BigInteger.ZERO, BigInteger.valueOf(3), order, null);
		// The fair benchmark owns the timing boundary. Keep the legacy in-class
		// counters disabled even when this test is run after RingCTTest in one JVM.
		BulletCT.counter = 0L;
		BulletCT.ptime = 0L;
		BulletCT.vtime = 0L;
		ZGSX23.counter = 0L;
		ZGSX23.ptime = 0L;
		ZGSX23.vtime = 0L;
	}

	@Test
	public void compareRingCtSchemesOnSharedTransactions() {
		int sourceCount = Integer.getInteger("mosaicct.sourceCount", this.ringSize / 16);
		int targetCount = Integer.getInteger("mosaicct.targetCount", this.ringSize / 16);
		int beta = Integer.getInteger("mosaicct.beta", 64);
		List<Integer> enabledSchemes = enabledSchemes();
		validateProtocolParameters(sourceCount, targetCount, beta);
		int measuredSamples = this.instances - this.warmups;
		if (enabledSchemes.size() > 1 && measuredSamples % enabledSchemes.size() != 0) {
			throw new IllegalArgumentException("measured samples (instances - warmups) must be a multiple of "
					+ enabledSchemes.size() + " so every enabled scheme has the same execution-order exposure");
		}
		int rangeDimension = targetCount * beta;
		int bulletResponseDimension = this.ringSize + sourceCount + rangeDimension;
		int bulletCompressionDimension = nextPowerOfTwo(bulletResponseDimension);
		int mosaicSpResponseDimension = this.ringSize + 2 * sourceCount + rangeDimension;
		int mosaicSpCompressionDimension = mosaicSpResponseDimension;
		int zgsx23ResponseDimension = this.ringSize + rangeDimension;
		int zgsx23CompressionDimension = nextPowerOfTwo(zgsx23ResponseDimension);

		VectorP g = generators(this.ringSize + rangeDimension, "shared-g");
		VectorP h = generators(this.ringSize + rangeDimension, "shared-h");
		VectorP tagG = generators(sourceCount, "shared-tag-g");
		VectorP tagH = generators(sourceCount, "shared-tag-h");
		VectorP mosaicSpRingG = g.subVector(0, this.ringSize);
		VectorP mosaicSpRangeG = g.subVector(this.ringSize, g.size());
		List<Integer> selectedIndices = IntStream.range(0, sourceCount).boxed().collect(Collectors.toList());

		Timing bullet = new Timing();
		Timing zgsx = new Timing();
		Timing mosaicSp = new Timing();
		for (int iteration = 0; iteration < this.instances; iteration++) {
			String phase = iteration < this.warmups ? "warm-up" : "measured";
			System.out.printf(
					"PROGRESS|N=%d|K=%d|J=%d|beta=%d|iteration=%d/%d|phase=%s|status=started%n",
					this.ringSize, sourceCount, targetCount, beta,
					iteration + 1, this.instances, phase);
			System.out.flush();
			TransactionData data = transaction(sourceCount, targetCount, beta, selectedIndices);
			boolean measured = iteration >= this.warmups;
			for (int offset = 0; offset < enabledSchemes.size(); offset++) {
				int scheme = enabledSchemes.get((iteration + offset) % enabledSchemes.size());
				runScheme(scheme, measured, data, selectedIndices, g, h, tagG, tagH,
						mosaicSpRingG, mosaicSpRangeG, sourceCount, targetCount, beta,
						bullet, zgsx, mosaicSp);
				System.out.printf(
						"PROGRESS|N=%d|K=%d|J=%d|beta=%d|iteration=%d/%d|scheme=%s|status=completed%n",
						this.ringSize, sourceCount, targetCount, beta,
						iteration + 1, this.instances, schemeName(scheme));
				System.out.flush();
			}
		}

		if (enabledSchemes.contains(0)) {
			printTiming("BulletCT", bullet, sourceCount, targetCount, beta);
		}
		if (enabledSchemes.contains(1)) {
			printTiming("ZGSX23", zgsx, sourceCount, targetCount, beta);
		}
		if (enabledSchemes.contains(2)) {
			printTiming("MosaicCT_sp", mosaicSp, sourceCount, targetCount, beta);
		}
		if (enabledSchemes.contains(0)) {
			int proofElements = ProtocolSizeMetrics.bulletCtCoreProofElements(
					this.ringSize, sourceCount, targetCount, beta);
			int proofBytes = ProtocolSizeMetrics.bulletCtCoreProofNormalizedBytes(
					this.ringSize, sourceCount, targetCount, beta);
			int transactionElements = ProtocolSizeMetrics.bulletCtTransactionDlogElements(
					this.ringSize, sourceCount, targetCount, beta);
			int transactionBytes = ProtocolSizeMetrics.bulletCtTransactionNormalizedBytes(
					this.ringSize, sourceCount, targetCount, beta);
			System.out.println("BulletCT Proof Size (paper-normalized):" + proofElements
					+ " elements, " + proofBytes + " bytes; compressed DLOG encoding:"
					+ ProtocolSizeMetrics.bulletCtCoreProofBytes(
							this.ringSize, sourceCount, targetCount, beta) + " bytes");
			System.out.println("BulletCT Transaction Size (paper-normalized):"
					+ transactionElements + " elements, " + transactionBytes + " bytes");
			printSizeRecord("BulletCT", sourceCount, targetCount, beta,
					proofElements, proofBytes, transactionElements, transactionBytes,
					Integer.toString(ProtocolSizeMetrics.bulletCtCoreProofBytes(
							this.ringSize, sourceCount, targetCount, beta)),
					Integer.toString(ProtocolSizeMetrics.bulletCtTransactionEncodedBytes(
							this.ringSize, sourceCount, targetCount, beta)),
					bulletResponseDimension, bulletCompressionDimension);
		}
		if (enabledSchemes.contains(1)) {
			int proofElements = ProtocolSizeMetrics.zgsx23CoreProofNormalizedElements(
					this.ringSize, targetCount, beta);
			int proofBytes = ProtocolSizeMetrics.zgsx23CoreProofNormalizedBytes(
					this.ringSize, targetCount, beta);
			int transactionElements = ProtocolSizeMetrics.zgsx23TransactionNormalizedElements(
					this.ringSize, targetCount, beta);
			int transactionBytes = ProtocolSizeMetrics.zgsx23TransactionNormalizedBytes(
					this.ringSize, targetCount, beta);
			System.out.println("ZGSX23 Proof Size (paper-normalized):"
					+ ProtocolSizeMetrics.zgsx23CoreDlogElements(this.ringSize, targetCount, beta)
					+ " DLOG + " + ProtocolSizeMetrics.zgsx23RsaElements()
					+ " RSA-equivalent = " + proofElements + " elements, " + proofBytes + " bytes");
			System.out.println("ZGSX23 Transaction Size (paper-normalized):"
					+ transactionElements + " elements, " + transactionBytes + " bytes");
			printSizeRecord("ZGSX23", sourceCount, targetCount, beta,
					proofElements, proofBytes, transactionElements, transactionBytes,
					"NA", "NA", zgsx23ResponseDimension, zgsx23CompressionDimension);
		}
		if (enabledSchemes.contains(2)) {
			int proofElements = ProtocolSizeMetrics.mosaicCtSpCompressedProofElements(
					this.ringSize, sourceCount, targetCount, beta);
			int proofBytes = ProtocolSizeMetrics.mosaicCtSpCompressedProofNormalizedBytes(
					this.ringSize, sourceCount, targetCount, beta);
			int transactionElements = ProtocolSizeMetrics.mosaicCtSpTransactionElements(
					this.ringSize, sourceCount, targetCount, beta);
			int transactionBytes = ProtocolSizeMetrics.mosaicCtSpTransactionNormalizedBytes(
					this.ringSize, sourceCount, targetCount, beta);
			System.out.println("MosaicCT_sp Proof Size (paper-normalized):" + proofElements
					+ " elements, " + proofBytes + " bytes; compressed DLOG encoding:"
					+ ProtocolSizeMetrics.mosaicCtSpCompressedProofBytes(
							this.ringSize, sourceCount, targetCount, beta) + " bytes");
			System.out.println("MosaicCT_sp Transaction Size (paper-normalized):"
					+ transactionElements + " elements, " + transactionBytes + " bytes");
			printSizeRecord("MosaicCT_sp", sourceCount, targetCount, beta,
					proofElements, proofBytes, transactionElements, transactionBytes,
					Integer.toString(ProtocolSizeMetrics.mosaicCtSpCompressedProofBytes(
							this.ringSize, sourceCount, targetCount, beta)),
					Integer.toString(ProtocolSizeMetrics.mosaicCtSpTransactionEncodedBytes(
							this.ringSize, sourceCount, targetCount, beta)),
					mosaicSpResponseDimension, mosaicSpCompressionDimension);
		}
	}

	private void printSizeRecord(String scheme, int sourceCount, int targetCount, int beta,
			int proofElements, int proofBytes, int transactionElements, int transactionBytes,
			String encodedProofBytes, String encodedTransactionBytes,
			int responseDimension, int compressionDimension) {
		System.out.printf("SIZE|scheme=%s|N=%d|K=%d|J=%d|beta=%d"
				+ "|proofElements=%d|proofBytes=%d|transactionElements=%d|transactionBytes=%d"
				+ "|encodedProofBytes=%s|encodedTransactionBytes=%s"
				+ "|responseDimension=%d|compressionDimension=%d"
				+ "|paddingGroup=identity|paddingScalar=zero"
				+ "|sizeModel=paper-normalized-32-byte-elements%n",
				scheme, this.ringSize, sourceCount, targetCount, beta,
				proofElements, proofBytes, transactionElements, transactionBytes,
				encodedProofBytes, encodedTransactionBytes, responseDimension, compressionDimension);
	}

	private List<Integer> enabledSchemes() {
		String configured = System.getProperty("mosaicct.schemes", "BulletCT,ZGSX23,MosaicCT_sp");
		List<Integer> result = new ArrayList<>();
		for (String value : configured.split(",")) {
			String name = value.trim();
			int scheme;
			if ("BulletCT".equalsIgnoreCase(name)) {
				scheme = 0;
			} else if ("ZGSX23".equalsIgnoreCase(name)) {
				scheme = 1;
			} else if ("MosaicCT_sp".equalsIgnoreCase(name)) {
				scheme = 2;
			} else {
				throw new IllegalArgumentException("unknown scheme: " + name);
			}
			if (!result.contains(scheme)) {
				result.add(scheme);
			}
		}
		if (result.isEmpty()) {
			throw new IllegalArgumentException("at least one scheme must be enabled");
		}
		return result;
	}

	private void runScheme(int scheme, boolean measured, TransactionData data,
			List<Integer> selectedIndices, VectorP g, VectorP h, VectorP tagG, VectorP tagH,
			VectorP mosaicSpRingG, VectorP mosaicSpRangeG, int sourceCount, int targetCount,
			int beta, Timing bullet, Timing zgsx, Timing mosaicSp) {
		long proveStart = System.nanoTime();
		Verification proof;
		BulletCT bulletValue = null;
		ZGSX23 zgsxValue = null;
		MosaicCT_sp mosaicSpValue = null;
		if (scheme == 0) {
			bulletValue = new BulletCT(g, h, tagG, tagH, sourceCount, targetCount, beta,
					data.publicKeys, data.selectedTags, data.ringAmounts, data.targetAmounts,
					data.secretKeys, selectedIndices, data.selectionAndRangeBits,
					data.selectedBlindings, data.targetBlindings);
			proof = bulletValue::verify;
		} else if (scheme == 1) {
			zgsxValue = new ZGSX23(g, h, sourceCount, targetCount, beta,
					data.publicKeys, data.allTags, data.ringAmounts, data.targetAmounts,
					data.secretKeys, selectedIndices, data.selectionAndRangeBits,
					data.selectedBlindings, data.targetBlindings);
			proof = zgsxValue::verify;
		} else if (scheme == 2) {
			mosaicSpValue = new MosaicCT_sp(mosaicSpRingG, tagG, tagH, mosaicSpRangeG,
					data.publicKeys, data.selectedTags, data.ringAmounts, data.targetAmounts,
					data.secretKeys, selectedIndices, data.targetValues,
					data.selectedBlindings, data.targetBlindings, beta);
			proof = mosaicSpValue::verify;
		} else {
			throw new IllegalArgumentException("unknown scheme id: " + scheme);
		}
		long proveEnd = System.nanoTime();
		if (bulletValue != null) {
			assertEquals(ProtocolSizeMetrics.bulletCtCoreProofElements(
					this.ringSize, sourceCount, targetCount, beta), bulletValue.proofElementCount());
			assertEquals(ProtocolSizeMetrics.bulletCtCoreProofBytes(
					this.ringSize, sourceCount, targetCount, beta), bulletValue.proofSizeBytes());
		}
		if (zgsxValue != null) {
			assertEquals(ProtocolSizeMetrics.zgsx23JavaTranscriptDlogElements(
					this.ringSize, targetCount, beta), zgsxValue.javaTranscriptDlogElementCount());
			assertEquals(ProtocolSizeMetrics.zgsx23JavaTranscriptDlogBytes(
					this.ringSize, targetCount, beta), zgsxValue.javaTranscriptDlogSizeBytes());
		}
		if (mosaicSpValue != null) {
			assertEquals(mosaicSpValue.responseDimension(),
					mosaicSpValue.compressionDimension());
			assertEquals(ProtocolSizeMetrics.mosaicCtSpCompressedProofElements(
					this.ringSize, sourceCount, targetCount, beta), mosaicSpValue.proofElementCount());
			assertEquals(ProtocolSizeMetrics.mosaicCtSpCompressedProofBytes(
					this.ringSize, sourceCount, targetCount, beta), mosaicSpValue.proofSizeBytes());
			assertEquals(ProtocolSizeMetrics.mosaicCtSpTransactionElements(
					this.ringSize, sourceCount, targetCount, beta), mosaicSpValue.transactionElementCount());
		}
		long verifyStart = System.nanoTime();
		boolean accepted = proof.verify();
		long verifyEnd = System.nanoTime();
		assertTrue(accepted);

		if (measured) {
			Timing timing = scheme == 0 ? bullet
					: scheme == 1 ? zgsx
					: mosaicSp;
			timing.proveNanos.add(proveEnd - proveStart);
			timing.verifyNanos.add(verifyEnd - verifyStart);
		}
	}

	private TransactionData transaction(int sourceCount, int targetCount, int beta,
			List<Integer> selectedIndices) {
		TransactionData data = new TransactionData();
		data.secretKeys = IntStream.range(0, this.ringSize)
				.mapToObj(i -> this.commiter.rand()).collect(Collectors.toList());
		data.publicKeys = data.secretKeys.stream().map(this.commiter::mulG).collect(Collectors.toList());
		data.allTags = data.secretKeys.stream().map(this.commiter::mulTag).collect(Collectors.toList());
		data.selectedTags = selectedIndices.stream().map(data.allTags::get).collect(Collectors.toList());

		int valueBits = Math.min(beta, 16);
		int valueBound = 1 << valueBits;
		List<BigInteger> ringValues = IntStream.range(0, this.ringSize)
				.mapToObj(i -> BigInteger.valueOf(this.valuesRandom.nextInt(valueBound)))
				.collect(Collectors.toList());
		List<BigInteger> ringBlindings = IntStream.range(0, this.ringSize)
				.mapToObj(i -> this.commiter.rand()).collect(Collectors.toList());
		data.targetValues = IntStream.range(0, targetCount)
				.mapToObj(i -> BigInteger.valueOf(this.valuesRandom.nextInt(valueBound)))
				.collect(Collectors.toList());
		data.targetBlindings = IntStream.range(0, targetCount)
				.mapToObj(i -> this.commiter.rand()).collect(Collectors.toList());

		BigInteger targetSum = data.targetValues.stream().reduce(BigInteger.ZERO, BigInteger::add);
		BigInteger average = targetSum.divide(BigInteger.valueOf(sourceCount));
		for (int k = 0; k < sourceCount; k++) {
			BigInteger sourceValue = k == sourceCount - 1
					? targetSum.subtract(average.multiply(BigInteger.valueOf(sourceCount - 1)))
					: average;
			ringValues.set(selectedIndices.get(k), sourceValue);
		}

		data.ringAmounts = IntStream.range(0, this.ringSize)
				.mapToObj(i -> this.commiter.commitToA(ringValues.get(i), ringBlindings.get(i)))
				.collect(Collectors.toList());
		data.targetAmounts = IntStream.range(0, targetCount)
				.mapToObj(i -> this.commiter.commitToA(
						data.targetValues.get(i), data.targetBlindings.get(i)))
				.collect(Collectors.toList());
		data.selectedBlindings = selectedIndices.stream()
				.map(ringBlindings::get).collect(Collectors.toList());
		data.selectionAndRangeBits = new ArrayList<>();
		for (int i = 0; i < this.ringSize; i++) {
			data.selectionAndRangeBits.add(selectedIndices.contains(i) ? BigInteger.ONE : BigInteger.ZERO);
		}
		for (BigInteger targetValue : data.targetValues) {
			for (int bit = 0; bit < beta; bit++) {
				data.selectionAndRangeBits.add(targetValue.testBit(bit) ? BigInteger.ONE : BigInteger.ZERO);
			}
		}
		return data;
	}

	private VectorP generators(int size, String domain) {
		return VectorP.from(IntStream.range(0, size)
				.mapToObj(i -> new BouncyCommitment(BouncyKey.mapIntoBN128(
						BigInteger.valueOf(("FairComparison/" + domain + "/" + i).hashCode()),
						this.curve, this.q)))
				.collect(Collectors.toList()));
	}

	private static int nextPowerOfTwo(int value) {
		int result = 1;
		while (result < value) {
			result <<= 1;
		}
		return result;
	}

	private static String schemeName(int scheme) {
		if (scheme == 0) {
			return "BulletCT";
		}
		if (scheme == 1) {
			return "ZGSX23";
		}
		if (scheme == 2) {
			return "MosaicCT_sp";
		}
		throw new IllegalArgumentException("unknown scheme id: " + scheme);
	}

	private void validateProtocolParameters(int sourceCount, int targetCount, int beta) {
		if (sourceCount <= 0 || sourceCount > this.ringSize) {
			throw new IllegalArgumentException("sourceCount must be in [1, ringSize]");
		}
		if (targetCount <= 0) {
			throw new IllegalArgumentException("targetCount must be positive");
		}
		if (beta < 16 || beta > 128) {
			throw new IllegalArgumentException("beta must be in [16, 128]");
		}
	}

	private void printTiming(String name, Timing timing, int sourceCount, int targetCount, int beta) {
		Statistics prove = Statistics.of(timing.proveNanos);
		Statistics verify = Statistics.of(timing.verifyNanos);
		System.out.printf("%s Prove Time:%.5fms (median %.5fms, sd %.5fms)%n",
				name, prove.meanMillis, prove.medianMillis, prove.standardDeviationMillis);
		System.out.printf("%s Verify Time:%.5fms (median %.5fms, sd %.5fms)%n",
				name, verify.meanMillis, verify.medianMillis, verify.standardDeviationMillis);
		System.out.printf("RESULT|scheme=%s|N=%d|K=%d|J=%d|beta=%d|samples=%d"
				+ "|proveMeanMs=%.5f|proveMedianMs=%.5f|proveSdMs=%.5f"
				+ "|verifyMeanMs=%.5f|verifyMedianMs=%.5f|verifySdMs=%.5f"
				+ "|proveScope=proof-construction|verifyScope=in-memory-public-verify%n",
				name, this.ringSize, sourceCount, targetCount, beta, timing.proveNanos.size(),
				prove.meanMillis, prove.medianMillis, prove.standardDeviationMillis,
				verify.meanMillis, verify.medianMillis, verify.standardDeviationMillis);
	}

	@FunctionalInterface
	private interface Verification {
		boolean verify();
	}

	private static final class Timing {
		private final List<Long> proveNanos = new ArrayList<>();
		private final List<Long> verifyNanos = new ArrayList<>();
	}

	private static final class Statistics {
		private final double meanMillis;
		private final double medianMillis;
		private final double standardDeviationMillis;

		private Statistics(double meanMillis, double medianMillis, double standardDeviationMillis) {
			this.meanMillis = meanMillis;
			this.medianMillis = medianMillis;
			this.standardDeviationMillis = standardDeviationMillis;
		}

		private static Statistics of(List<Long> nanos) {
			if (nanos.isEmpty()) {
				throw new IllegalArgumentException("at least one timing sample is required");
			}
			List<Long> sorted = new ArrayList<>(nanos);
			sorted.sort(Long::compareTo);
			double mean = nanos.stream().mapToDouble(Long::doubleValue).average().orElseThrow();
			int middle = sorted.size() / 2;
			double median = sorted.size() % 2 == 0
					? (sorted.get(middle - 1) + sorted.get(middle)) / 2.0
					: sorted.get(middle);
			double variance = nanos.stream()
					.mapToDouble(value -> {
						double difference = value - mean;
						return difference * difference;
					})
					.sum() / nanos.size();
			return new Statistics(
					mean / TestConstants.NANO_TO_MILLIS,
					median / TestConstants.NANO_TO_MILLIS,
					Math.sqrt(variance) / TestConstants.NANO_TO_MILLIS);
		}
	}

	private static final class TransactionData {
		private List<BigInteger> secretKeys;
		private List<Commitment> publicKeys;
		private List<Commitment> selectedTags;
		private List<Commitment> allTags;
		private List<Commitment> ringAmounts;
		private List<Commitment> targetAmounts;
		private List<BigInteger> targetValues;
		private List<BigInteger> selectedBlindings;
		private List<BigInteger> targetBlindings;
		private List<BigInteger> selectionAndRangeBits;
	}

}
