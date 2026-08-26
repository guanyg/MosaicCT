package ZKP;

import static org.junit.Assert.assertTrue;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import org.bouncycastle.math.ec.ECCurve;
import org.junit.Before;
import org.junit.Test;

import com.google.common.collect.Lists;

import commitment.BouncyCommitment;
import commitment.Commiter;
import commitment.Commitment;
import config.BouncyKey;
import config.CommiterConfig;
import ringct.BulletCT;
import ringct.ZGSX23;
import structure.VectorP;
import utils.HashUtils;
import zkp.TestConstants;

public class RingCTTest {
	private Commiter commiter;

	private final int instances = Integer.getInteger("mosaicct.instances", 15);
	private final int ringSize = Integer.getInteger("mosaicct.ringSize", 64);

	private BigInteger n, q;
	private ECCurve curve;

	private final Random rand = new Random(100);

	@Before
	public void init() {
		CommiterConfig.getInstance().init(new BouncyKey("bn128"));
		this.commiter = CommiterConfig.getInstance().getCommiter();
		this.n = CommiterConfig.getInstance().getKey().getN();
		this.q = CommiterConfig.getInstance().getKey().getQ();
		this.curve = new ECCurve.Fp(q, BigInteger.ZERO, BigInteger.valueOf(3), n, null);
	}

	@Test
	public void testBulletCT() {

		validateExperimentConfig();
		int Rsize = ringSize; // ring size
		int K = Rsize / 16; // number of secrets
		int beta = 64; // no of bits for range proofs
		int limit = 1 << 16; // [0, 31]

		int J = Rsize / 16; // number of target commitments

		int size = Rsize + beta * J;

		VectorP gs = VectorP.from(IntStream.range(0, size)
				.mapToObj(i -> new BouncyCommitment(BouncyKey.mapIntoBN128(
						BigInteger.valueOf(String.valueOf(Math.random() + System.nanoTime()).hashCode()), curve, q)))
				.collect(Collectors.toList()));

		VectorP hs = VectorP.from(IntStream.range(0, size)
				.mapToObj(i -> new BouncyCommitment(BouncyKey.mapIntoBN128(
						BigInteger.valueOf(String.valueOf(Math.random() + System.nanoTime()).hashCode()), curve, q)))
				.collect(Collectors.toList()));

		VectorP gks = VectorP.from(IntStream.range(0, K)
				.mapToObj(i -> new BouncyCommitment(BouncyKey.mapIntoBN128(
						BigInteger.valueOf(String.valueOf(Math.random() + System.nanoTime()).hashCode()), curve, q)))
				.collect(Collectors.toList()));

		VectorP hks = VectorP.from(IntStream.range(0, K)
				.mapToObj(i -> new BouncyCommitment(BouncyKey.mapIntoBN128(
						BigInteger.valueOf(String.valueOf(Math.random() + System.nanoTime()).hashCode()), curve, q)))
				.collect(Collectors.toList()));

		List<Commitment> pks, tags, A_Rs, A_Ts;
		List<BigInteger> b, sks, aR, aS, aT, rR, rS, rT; // sum_aS = sum_aT
		List<Integer> idx_ks;

		for (int cnt = 0; cnt < this.instances; cnt++) { // repeat for data collection
			System.out.println(cnt);

			pks = Lists.newLinkedList();
			tags = Lists.newLinkedList();
			sks = Lists.newLinkedList();
			b = Lists.newLinkedList();
			idx_ks = Lists.newLinkedList();

			A_Rs = Lists.newLinkedList();
			A_Ts = Lists.newLinkedList();

			aR = Lists.newLinkedList();
			aS = Lists.newLinkedList();
			aT = Lists.newLinkedList();
			rR = Lists.newLinkedList();
			rS = Lists.newLinkedList();
			rT = Lists.newLinkedList();

			for (int j = 0; j < Rsize; j++) {
				BigInteger sk = this.commiter.rand();
				sks.add(sk);
				pks.add(this.commiter.mulG(sk));
				b.add(BigInteger.ZERO);

				BigInteger aSj = BigInteger.valueOf(rand.nextInt(limit));
				BigInteger rSj = this.commiter.rand();
				aR.add(aSj);
				rR.add(rSj);
				A_Rs.add(this.commiter.commitToA(aSj, rSj));
			}

			for (int j = 0; j < J; j++) {
				BigInteger aTj = BigInteger.valueOf(rand.nextInt(limit));
				BigInteger rTj = this.commiter.rand();
				aT.add(aTj);
				rT.add(rTj);
				A_Ts.add(this.commiter.commitToA(aTj, rTj));

				for (int z = 0; z < beta; z++) {
					if (aTj.testBit(z))
						b.add(BigInteger.ONE);
					else
						b.add(BigInteger.ZERO);
				}
			}

			BigInteger sumT = aT.stream().reduce(BigInteger.ZERO, BigInteger::add);

			// source commitments, amounts
			BigInteger avg = sumT.divide(BigInteger.valueOf(K));

			// num of secrets, source amounts
			for (int k = 0; k < K; k++) {
				int idx = k; // [1,2,3]
				idx_ks.add(idx);
				b.set(idx, BigInteger.ONE);
				BigInteger sk = sks.get(idx);
				tags.add(this.commiter.mulTag(sk));

				BigInteger aSj = (k != K - 1) ? avg : sumT.subtract(avg.multiply(BigInteger.valueOf(K - 1)));

				aR.set(idx, aSj);
				A_Rs.set(idx, this.commiter.commitToA(aSj, rR.get(idx)));

				aS.add(aR.get(idx));
				rS.add(rR.get(idx));

			}

			BigInteger sumS = aS.stream().reduce(BigInteger.ZERO, BigInteger::add);

			if (sumS.compareTo(sumT) != 0) {
				System.out.println("sumS != sumT");
				return;
			}

			BulletCT ringCT = new BulletCT(gs, hs, gks, hks, K, J, beta, pks, tags, A_Rs, A_Ts, sks, idx_ks, b, rS, rT);
			assertTrue(ringCT.verify());

			BulletCT.counter++;
		}

		System.out.println("BulletCT Prove Time:"
				+ BulletCT.ptime / (instances - TestConstants.WARMUPS) / TestConstants.NANO_TO_MILLIS + "ms");
		System.out.println("BulletCT Verify Time:"
				+ BulletCT.vtime / (instances - TestConstants.WARMUPS) / TestConstants.NANO_TO_MILLIS + "ms");
	}
	
	@Test
	public void testZGSX23() {

		validateExperimentConfig();
		int Rsize = ringSize; // ring size
		int K = Rsize / 16; // number of secrets
		int beta = 64; // no of bits for range proofs
		int limit = 1 << 16; // [0, 31]
		int J = Rsize / 16; // number of target commitments

		int size = Rsize + beta * J;

		VectorP gs = VectorP.from(IntStream.range(0, size)
				.mapToObj(i -> new BouncyCommitment(BouncyKey.mapIntoBN128(
						BigInteger.valueOf(String.valueOf(Math.random() + System.nanoTime()).hashCode()), curve, q)))
				.collect(Collectors.toList()));

		VectorP hs = VectorP.from(IntStream.range(0, size)
				.mapToObj(i -> new BouncyCommitment(BouncyKey.mapIntoBN128(
						BigInteger.valueOf(String.valueOf(Math.random() + System.nanoTime()).hashCode()), curve, q)))
				.collect(Collectors.toList()));

		List<Commitment> pks, tags, A_Rs, A_Ts;
		List<BigInteger> b, sks, aR, aS, aT, rR, rS, rT; // sum_aS = sum_aT
		List<Integer> idx_ks;

		for (int cnt = 0; cnt < instances; cnt++) { // repeat for data collection
			System.out.println(cnt);

			pks = Lists.newLinkedList();
			tags = Lists.newLinkedList();
			sks = Lists.newLinkedList();
			b = Lists.newLinkedList();
			idx_ks = Lists.newLinkedList();

			A_Rs = Lists.newLinkedList();
			A_Ts = Lists.newLinkedList();

			aR = Lists.newLinkedList();
			aS = Lists.newLinkedList();
			aT = Lists.newLinkedList();
			rR = Lists.newLinkedList();
			rS = Lists.newLinkedList();
			rT = Lists.newLinkedList();

			for (int j = 0; j < Rsize; j++) {
				BigInteger sk = this.commiter.rand();
				sks.add(sk);
				tags.add(this.commiter.mulTag(sk));
				pks.add(this.commiter.mulG(sk));
				b.add(BigInteger.ZERO);

				BigInteger aSj = BigInteger.valueOf(rand.nextInt(limit));
				BigInteger rSj = this.commiter.rand();
				aR.add(aSj);
				rR.add(rSj);
				A_Rs.add(this.commiter.commitToA(aSj, rSj));
			}

			for (int j = 0; j < J; j++) {
				BigInteger aTj = BigInteger.valueOf(rand.nextInt(limit));
				BigInteger rTj = this.commiter.rand();
				aT.add(aTj);
				rT.add(rTj);
				A_Ts.add(this.commiter.commitToA(aTj, rTj));

				for (int z = 0; z < beta; z++) {
					if (aTj.testBit(z))
						b.add(BigInteger.ONE);
					else
						b.add(BigInteger.ZERO);
				}
			}

			BigInteger sumT = aT.stream().reduce(BigInteger.ZERO, BigInteger::add);

			// source commitments, amounts
			BigInteger avg = sumT.divide(BigInteger.valueOf(K));

			// num of secrets, source amounts
			for (int k = 0; k < K; k++) {
				int idx = k; // [1,2,3]
				idx_ks.add(idx);
				b.set(idx, BigInteger.ONE);
				BigInteger aSj = (k != K - 1) ? avg : sumT.subtract(avg.multiply(BigInteger.valueOf(K - 1)));

				aR.set(idx, aSj);
				A_Rs.set(idx, this.commiter.commitToA(aSj, rR.get(idx)));

				aS.add(aR.get(idx));
				rS.add(rR.get(idx));

			}

			BigInteger sumS = aS.stream().reduce(BigInteger.ZERO, BigInteger::add);

			if (sumS.compareTo(sumT) != 0) {
				System.out.println("sumS != sumT");
				return;
			}
			ZGSX23 proof = new ZGSX23(gs, hs, K, J, beta, pks, tags, A_Rs, A_Ts, sks, idx_ks, b, rS, rT);

			assertTrue(proof.verify());

			ZGSX23.counter++;
		}

		System.out.println("ZGSX23 Prove Time:"
				+ ZGSX23.ptime / (instances - TestConstants.WARMUPS) / TestConstants.NANO_TO_MILLIS + "ms");
		System.out.println("ZGSX23 Verify Time:"
				+ ZGSX23.vtime / (instances - TestConstants.WARMUPS) / TestConstants.NANO_TO_MILLIS + "ms");
	}

	public List<Commitment> hashToPrimes(List<Commitment> pks) {

		BigInteger q = CommiterConfig.getInstance().getKey().getQ();

		ECCurve curve = new ECCurve.Fp(q, BigInteger.ZERO, BigInteger.valueOf(3), this.n, null);
		List<Commitment> qs = Lists.newLinkedList();
		for (int i = 0; i < pks.size(); i++) {

			BigInteger x, y;

			x = HashUtils.hash(Arrays.asList(pks.get(i))).mod(this.n);

			x = x.subtract(BigInteger.ONE);
			do {
				x = x.add(BigInteger.ONE);
				if (!x.isProbablePrime(100)) {
					continue;
				}

				BigInteger ySquared = x.pow(3).add(BigInteger.valueOf(3)).mod(q);
				y = ySquared.modPow((q.add(BigInteger.ONE)).divide(BigInteger.valueOf(4)), q);
				if (y.modPow(BigInteger.valueOf(2), q).equals(ySquared)) {
					break;
				}
			} while (true);

			qs.add(new BouncyCommitment(curve.validatePoint(x, y)));
		}

		return qs;
	}

	private void validateExperimentConfig() {
		if (instances <= TestConstants.WARMUPS) {
			throw new IllegalArgumentException("mosaicct.instances must be greater than "
					+ TestConstants.WARMUPS + " so measured runs remain after warm-up");
		}
		if (ringSize < 16 || ringSize % 16 != 0) {
			throw new IllegalArgumentException("mosaicct.ringSize must be at least 16 and divisible by 16");
		}
	}
}
