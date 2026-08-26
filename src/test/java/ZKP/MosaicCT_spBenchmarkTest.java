package ZKP;

import static org.junit.Assert.assertTrue;

import java.math.BigInteger;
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
import ringct.MosaicCT_sp;
import structure.VectorP;
import utils.ProtocolSizeMetrics;
import zkp.TestConstants;

public class MosaicCT_spBenchmarkTest {

	private final int instances = Integer.getInteger("mosaicct.instances", 15);
	private final int ringSize = Integer.getInteger("mosaicct.ringSize", 64);
	private final int beta = 64;
	private final Random random = new Random(100);

	private Commiter commiter;
	private ECCurve curve;
	private BigInteger q;

	@Before
	public void init() {
		if (this.instances <= TestConstants.WARMUPS) {
			throw new IllegalArgumentException("mosaicct.instances must be greater than " + TestConstants.WARMUPS);
		}
		if (this.ringSize < 16 || this.ringSize % 16 != 0) {
			throw new IllegalArgumentException("mosaicct.ringSize must be at least 16 and divisible by 16");
		}
		CommiterConfig.getInstance().init(new BouncyKey("bn128"));
		this.commiter = CommiterConfig.getInstance().getCommiter();
		BigInteger n = CommiterConfig.getInstance().getKey().getN();
		this.q = CommiterConfig.getInstance().getKey().getQ();
		this.curve = new ECCurve.Fp(this.q, BigInteger.ZERO, BigInteger.valueOf(3), n, null);
	}

	@Test
	public void benchmarkCompressedFourPartMosaicCT_sp() {
		int tagCount = this.ringSize / 16;
		int targetCount = this.ringSize / 16;
		int rangeDimension = targetCount * this.beta;

		VectorP ringGenerators = generators(this.ringSize, "ring");
		VectorP tagGeneratorsG = generators(tagCount, "tag-g");
		VectorP tagGeneratorsH = generators(tagCount, "tag-h");
		VectorP rangeGenerators = generators(rangeDimension, "range");
		List<Integer> selectedIndices = IntStream.range(0, tagCount).boxed().collect(Collectors.toList());

		long proveNanos = 0;
		long verifyNanos = 0;
		for (int iteration = 0; iteration < this.instances; iteration++) {
			List<BigInteger> secretKeys = IntStream.range(0, this.ringSize)
					.mapToObj(i -> this.commiter.rand())
					.collect(Collectors.toList());
			List<Commitment> publicKeys = secretKeys.stream().map(this.commiter::mulG).collect(Collectors.toList());
			List<Commitment> tags = selectedIndices.stream()
					.map(secretKeys::get).map(this.commiter::mulTag).collect(Collectors.toList());

			List<BigInteger> ringBlindings = IntStream.range(0, this.ringSize)
					.mapToObj(i -> this.commiter.rand()).collect(Collectors.toList());
			List<BigInteger> ringValues = IntStream.range(0, this.ringSize)
					.mapToObj(i -> BigInteger.valueOf(this.random.nextInt(1 << 16))).collect(Collectors.toList());
			List<BigInteger> targetValues = IntStream.range(0, targetCount)
					.mapToObj(i -> BigInteger.valueOf(this.random.nextInt(1 << 16))).collect(Collectors.toList());
			List<BigInteger> targetBlindings = IntStream.range(0, targetCount)
					.mapToObj(i -> this.commiter.rand()).collect(Collectors.toList());
			BigInteger targetSum = targetValues.stream().reduce(BigInteger.ZERO, BigInteger::add);
			BigInteger average = targetSum.divide(BigInteger.valueOf(tagCount));
			for (int k = 0; k < tagCount; k++) {
				BigInteger sourceAmount = k == tagCount - 1
						? targetSum.subtract(average.multiply(BigInteger.valueOf(tagCount - 1)))
						: average;
				ringValues.set(selectedIndices.get(k), sourceAmount);
			}

			List<Commitment> ringAmounts = IntStream.range(0, this.ringSize)
					.mapToObj(i -> this.commiter.commitToA(ringValues.get(i), ringBlindings.get(i)))
					.collect(Collectors.toList());
			List<Commitment> targetAmounts = IntStream.range(0, targetCount)
					.mapToObj(i -> this.commiter.commitToA(targetValues.get(i), targetBlindings.get(i)))
					.collect(Collectors.toList());
			List<BigInteger> selectedBlindings = selectedIndices.stream()
					.map(ringBlindings::get).collect(Collectors.toList());

			long proveStart = System.nanoTime();
			MosaicCT_sp proof = new MosaicCT_sp(ringGenerators, tagGeneratorsG,
					tagGeneratorsH, rangeGenerators,
					publicKeys, tags, ringAmounts, targetAmounts, secretKeys, selectedIndices,
					targetValues, selectedBlindings, targetBlindings, this.beta);
			long proveEnd = System.nanoTime();
			long verifyStart = System.nanoTime();
			boolean valid = proof.verify();
			long verifyEnd = System.nanoTime();
			assertTrue(valid);

			if (iteration >= TestConstants.WARMUPS) {
				proveNanos += proveEnd - proveStart;
				verifyNanos += verifyEnd - verifyStart;
			}
		}

		int measured = this.instances - TestConstants.WARMUPS;
		System.out.println("MosaicCT_sp Prove Time:"
				+ proveNanos / measured / TestConstants.NANO_TO_MILLIS + "ms");
		System.out.println("MosaicCT_sp Verify Time:"
				+ verifyNanos / measured / TestConstants.NANO_TO_MILLIS + "ms");
		System.out.println("MosaicCT_sp Compressed Proof Size:"
				+ ProtocolSizeMetrics.mosaicCtSpCompressedProofElements(this.ringSize, tagCount, targetCount, this.beta)
				+ " elements, "
				+ ProtocolSizeMetrics.mosaicCtSpCompressedProofBytes(this.ringSize, tagCount, targetCount, this.beta)
				+ " encoded bytes");
		System.out.println("MosaicCT_sp Transaction Size:"
				+ ProtocolSizeMetrics.mosaicCtSpTransactionElements(this.ringSize, tagCount, targetCount, this.beta)
				+ " elements");
	}

	private VectorP generators(int size, String domain) {
		return VectorP.from(IntStream.range(0, size)
				.mapToObj(i -> new BouncyCommitment(BouncyKey.mapIntoBN128(
						BigInteger.valueOf(("MosaicCT_sp/" + domain + "/" + i).hashCode()), this.curve, this.q)))
				.collect(Collectors.toList()));
	}

}
