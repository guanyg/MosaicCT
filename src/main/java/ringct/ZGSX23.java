package ringct;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

import org.bouncycastle.math.ec.ECCurve;

import com.google.common.collect.Lists;

import commitment.BouncyCommitment;
import commitment.Commitment;
import config.CommiterConfig;
import structure.VectorB;
import structure.VectorP;
import utils.CryptoGenerator;
import utils.HashUtils;
import zkp.PedersenZKP;
import zkp.TestConstants;

public class ZGSX23 extends PedersenZKP {

	private static final long serialVersionUID = 1L;

	private VectorP gs, hs;

	private List<Commitment> Pks, Tags1;
	private List<Commitment> A_Ts;
	private List<Commitment> A_Rs;

	private BigInteger N; // ring size
	private BigInteger beta; // number of bits for range proofs
	private BigInteger J; // number of target commitments

	private Commitment B, C; // k of many, range, balance
	private Commitment T1, T2;
	private Commitment Q_hat;

	private VectorB l, r; // zeta(x), eta(x)

	private BigInteger hat_t, r_hatt, rbc; // tau_x, mu
	private BigInteger v; // bal pf x
	private BigInteger w; // pk proof

	public static long counter;
	public static long ptime = 0;
	public static long vtime = 0;

	public ZGSX23(VectorP gs, VectorP hs, int K, int J, int beta, List<Commitment> pks, List<Commitment> tags1,
			List<Commitment> A_Rs, List<Commitment> A_Ts, List<BigInteger> sks, List<Integer> idx_ks,
			List<BigInteger> b, List<BigInteger> rSs, List<BigInteger> rTs) {
		if (gs.size() != hs.size() || b.size() != gs.size() || A_Rs.size() != pks.size() || sks.size() != pks.size()
				|| A_Ts.size() != J || idx_ks.size() != K || tags1.size() != pks.size() || rTs.size() != J
				|| rSs.size() != K) {
			System.out.println("size unequal");
			return;
		}

		boolean trackLegacyTiming = counter > 0;
		long start = trackLegacyTiming ? System.nanoTime() : 0L;

		int size = gs.size();
		this.gs = gs;
		this.hs = hs;

		this.Pks = pks;
		this.Tags1 = tags1;

		this.N = BigInteger.valueOf(pks.size());
		this.J = BigInteger.valueOf(A_Ts.size());
		this.beta = BigInteger.valueOf(beta);

		this.A_Rs = A_Rs;
		this.A_Ts = A_Ts;

		List<Commitment> Qs = hashToPrimes();

		VectorP pksV = VectorP.from(pks);
		VectorB sksV = VectorB.from(idx_ks.stream().map(sks::get).collect(Collectors.toList()), this.n);
		VectorP tags1V = VectorP.from(tags1);
		VectorP QsV = VectorP.from(Qs);
		VectorP A_RsV = VectorP.from(A_Rs);
		VectorB rSsB = VectorB.from(rSs, this.n);
		VectorB rTsB = VectorB.from(rTs, this.n);

		VectorB b0s = VectorB.from(b, this.n);
		VectorB b1s = b0s.subConstant(BigInteger.ONE);
		VectorB r0s = VectorB.randoms(size, this.n);
		VectorB r1s = VectorB.randoms(size, this.n);

		BigInteger rb = CryptoGenerator.getRandomModQ(this.n);
		BigInteger rc = CryptoGenerator.getRandomModQ(this.n);
		BigInteger rt1 = CryptoGenerator.getRandomModQ(this.n); // tau1
		BigInteger rt2 = CryptoGenerator.getRandomModQ(this.n); // tau2
		BigInteger rf = CryptoGenerator.getRandomModQ(this.n);
		BigInteger rw = CryptoGenerator.getRandomModQ(this.n);

		this.B = this.gs.mulBAndSum(b0s).add(this.hs.mulBAndSum(b1s)).add(this.commiter.mulHA(rb));

		// challenge y, T2 for k of many + range
		BigInteger y = HashUtils.hash(this.Pks, this.B).mod(this.n);
		VectorB ys = VectorB.powerNWithSeed(size, y, y, this.n); // (y^1, y^2, y^3, ...y^{size})
		VectorB y_idxk = VectorB.from(idx_ks.stream().map(idx -> ys.getList().get(idx)).collect(Collectors.toList()),
				this.n);

		VectorP QsVk = VectorP.from(idx_ks.stream().map(idx -> QsV.getList().get(idx)).collect(Collectors.toList()));
		this.Q_hat = QsVk.mulBAndSum(y_idxk);

		BigInteger t2 = r0s.innerProd(ys.mul(r1s)).mod(this.n);
		this.T2 = this.commiter.commitToA(t2, rt2);

		// challenge z, T1 for k of many + range
		BigInteger z = HashUtils.hash(Arrays.asList(this.T2), y).mod(this.n);
		List<BigInteger> zs = VectorB.powerN(this.J.intValue() + 4, z, this.n).getList(); // (1, z^1, z^2, z^3,
																							// ...z^{J+3})

		VectorB twos = VectorB.powerN(this.beta.intValue(), BigInteger.valueOf(2), this.n); // (1, 2^1, 2^2,
																							// .2^{beta-1})
		BigInteger t1 = (b0s.subConstant(z)).innerProd(ys.mul(r1s)).mod(this.n);
		t1 = t1.add(r0s.innerProd(ys.mul(b1s.addConstant(z)))).mod(this.n);
		VectorB eta_term = VectorB.zeros(this.N.intValue(), this.n);
		for (int j = 0; j < this.J.intValue(); j++) {
			eta_term = eta_term.append(twos.mulConstant(zs.get(j + 3)));
		}
		t1 = t1.add(eta_term.innerProd(r0s)).mod(this.n);
		this.T1 = this.commiter.commitToA(t1, rt1);

		// challenge d
		BigInteger d = HashUtils.hash(Arrays.asList(this.T1), z).mod(this.n);
		List<BigInteger> ds = VectorB.powerN(5, d, this.n).getList(); // (1, d, d^2, ... d^4)

		VectorP gs_ = this.gs.addP(pksV.mulB(ys.mulConstant(d)).padZeros(size))
				.addP(QsV.mulB(ys.mulConstant(ds.get(4))).padZeros(size)).addP(A_RsV.mulB(ds.get(2)).padZeros(size))
				.addP(tags1V.mulB(ys.mulConstant(ds.get(3))).padZeros(size));

		this.C = gs_.mulBAndSum(r0s).add(this.hs.mulBAndSum(r1s)).add(this.commiter.mulHA(rc));
		// pk
		this.C = this.C.add(this.commiter.mulG(rw.negate().multiply(d).mod(this.n)))
				.add(this.commiter.mulTag(rw.negate().multiply(ds.get(3)).mod(this.n)));

		// bal
		this.C = this.C.add(this.commiter.mulHA(rf.multiply(ds.get(2)).mod(this.n)));

		// challenge x
		BigInteger x = HashUtils.hash(Arrays.asList(this.C), d).mod(this.n);
		BigInteger x2 = x.multiply(x).mod(this.n);

		// zeta, eta
		this.l = b0s.subConstant(z).add(r0s.mulConstant(x)); // b0s - z + r0s * x
		this.r = ys.mul(b1s.addConstant(z).add(r1s.mulConstant(x))).add(eta_term);
		this.hat_t = this.l.innerProd(this.r).mod(this.n);
		this.r_hatt = rt1.multiply(x).add(rt2.multiply(x2)).mod(this.n);
		this.r_hatt = this.r_hatt.add(rTsB.innerProd(VectorB.from(zs.subList(3, zs.size() - 1), this.n))).mod(this.n);
		this.rbc = rb.add(rc.multiply(x)).mod(this.n);

		// sum of src secrets
		this.w = sksV.innerProd(y_idxk).add(rw.multiply(x)).mod(this.n); // fs

		// balance proof
		this.v = rTsB.sum().subtract(rSsB.sum()).add(rf.multiply(x)).mod(this.n);

		// challenge e
		BigInteger e = HashUtils.hash(x).mod(this.n);
		VectorP hs_ = this.hs.mulB(ys.inverse());
		Commitment u = this.commiter.mulG(e);

		int paddedSize = nextPower2(gs_.size());

		VectorP gs_comp = gs_.padZeros(paddedSize);
		VectorP hs_comp = hs_.padZeros(paddedSize);
		VectorB l_comp = this.l.padZeros(paddedSize);
		VectorB r_comp = this.r.padZeros(paddedSize);

		compress(gs_comp, hs_comp, l_comp, r_comp, u, e);

		long end = trackLegacyTiming ? System.nanoTime() : 0L;

		if (trackLegacyTiming && counter >= TestConstants.WARMUPS) {
			ptime += (end - start);
		}
	}

	private final List<Commitment> Ls = Lists.newLinkedList();
	private final List<Commitment> Rs = Lists.newLinkedList();

	private BigInteger a, b;

	private void compress(VectorP gs, VectorP hs, VectorB as, VectorB bs, Commitment u, BigInteger e) {

		if (!isPower2(gs.size()) || gs.size() != hs.size()) {
			System.out.println("size not power of 2");
			return;
		}

		if (as.size() == 1) {
			this.a = as.getList().get(0);
			this.b = bs.getList().get(0);
			return;
		}

		int size = bs.size();
		int halfSize = size / 2;

		VectorP gsL = gs.subVector(0, halfSize);
		VectorP gsR = gs.subVector(halfSize, size);
		VectorP hsL = hs.subVector(0, halfSize);
		VectorP hsR = hs.subVector(halfSize, size);
		VectorB asL = as.subVector(0, halfSize);
		VectorB asR = as.subVector(halfSize, size);
		VectorB bsL = bs.subVector(0, halfSize);
		VectorB bsR = bs.subVector(halfSize, size);

		BigInteger sL = asR.innerProd(bsL).mod(this.n);
		BigInteger sR = asL.innerProd(bsR).mod(this.n);

		Commitment L = gsL.mulBAndSum(asR).add(hsR.mulBAndSum(bsL)).add(u.mul(sL));
		Commitment R = gsR.mulBAndSum(asL).add(hsL.mulBAndSum(bsR)).add(u.mul(sR));
		BigInteger c = HashUtils.hash(Arrays.asList(L, R), e).mod(this.n);
		BigInteger cInv = c.modInverse(this.n);

		this.Ls.add(L);
		this.Rs.add(R);

		VectorB asPrime = asL.mulConstant(c).add(asR.mulConstant(cInv));
		VectorB bsPrime = bsL.mulConstant(cInv).add(bsR.mulConstant(c));

		VectorP gsPrime = gsL.mulB(cInv).addP(gsR.mulB(c));
		VectorP hsPrime = hsL.mulB(c).addP(hsR.mulB(cInv));

		compress(gsPrime, hsPrime, asPrime, bsPrime, u, c);
	}

	@Override
	public boolean verify() {

		boolean trackLegacyTiming = counter > 0;
		long start = trackLegacyTiming ? System.nanoTime() : 0L;

		List<Commitment> Qs = hashToPrimes();

		int size = this.gs.size();
		VectorP A_TsV = VectorP.from(this.A_Ts);
		VectorP A_RsV = VectorP.from(this.A_Rs);
		VectorP pksV = VectorP.from(this.Pks);
		VectorP tags1V = VectorP.from(this.Tags1);
		VectorP QsV = VectorP.from(Qs);

		BigInteger y = HashUtils.hash(this.Pks, this.B).mod(this.n);
		VectorB ys = VectorB.powerNWithSeed(size, y, y, this.n); // (y^1, y^2, y^3, ...y^{size})
		BigInteger z = HashUtils.hash(Arrays.asList(this.T2), y).mod(this.n);
		List<BigInteger> zs = VectorB.powerN(this.J.intValue() + 4, z, this.n).getList(); // (1, z^1, z^2, z^3,
																							// ...z^{J+3})
		VectorB twos = VectorB.powerN(this.beta.intValue(), BigInteger.valueOf(2), this.n); // (1, 2^1, 2^2,
																							// .2^{beta-1})
		BigInteger d = HashUtils.hash(Arrays.asList(this.T1), z).mod(this.n);
		List<BigInteger> ds = VectorB.powerN(5, d, this.n).getList(); // (1, d, d^2, ... d^4)

		// challenge x
		BigInteger x = HashUtils.hash(Arrays.asList(this.C), d).mod(this.n);
		BigInteger x2 = x.multiply(x).mod(this.n);

		BigInteger fones = VectorB.ones(size, this.n).innerProd(ys).mod(this.n);
		BigInteger twobetas = twos.innerProd(VectorB.ones(this.beta.intValue(), this.n)).mod(this.n);
		BigInteger zsum = zs.subList(4, zs.size()).stream().reduce(BigInteger.ZERO, BigInteger::add).mod(this.n);

		BigInteger delta = (z.subtract(zs.get(2))).multiply(fones).mod(this.n);
		delta = delta.subtract(zsum.multiply(twobetas)).mod(this.n);

		Commitment ret1_l = this.commiter.commitToA(this.hat_t, this.r_hatt);
		Commitment ret1_r = this.commiter.mulGA(delta);
		ret1_r = ret1_r.add(A_TsV.mulBAndSum(VectorB.from(zs.subList(3, zs.size() - 1), this.n)));
		ret1_r = ret1_r.add(this.T1.mul(x)).add(this.T2.mul(x2));

		if (!ret1_l.equals(ret1_r)) {
			System.out.println("ret1_l != ret1_r");
			return false;
		}

		// challenge e
		BigInteger e = HashUtils.hash(x).mod(this.n);
		Commitment u = this.commiter.mulG(e);

		Commitment ret2_rr = this.B.add(this.C.mul(x)).add(this.commiter.mulG(this.w.multiply(d).mod(this.n)))
				.add(this.Q_hat.mul(ds.get(4))).add(this.commiter.mulTag(this.w.multiply(ds.get(3)).mod(this.n)))
				.add(A_TsV.mulBAndSum(VectorB.ones(this.J.intValue(), this.n).mulConstant(ds.get(2))))
				.sub(this.commiter.mulHA(this.rbc)).sub(this.commiter.mulHA(this.v.multiply(ds.get(2)).mod(this.n)));

		Commitment ret_comrr = ret2_rr.add(u.mul(this.hat_t));

		BigInteger ee = e;

		List<BigInteger> ccs = Lists.newLinkedList();
		int log_size = this.Ls.size();
		int sizeFull = 1 << log_size;
		for (int i = 0; i < log_size; i++) {
			Commitment L = this.Ls.get(i);
			Commitment R = this.Rs.get(i);
			BigInteger cc = HashUtils.hash(Arrays.asList(L, R), ee).mod(this.n);
			BigInteger cc2 = cc.multiply(cc).mod(this.n);
			BigInteger cc2Inv = cc2.modInverse(this.n);
			ee = cc;
			ccs.add(cc);

			ret_comrr = ret_comrr.add(L.mul(cc2Inv)).add(R.mul(cc2));
		}
		List<BigInteger> ccsInv = ccs.stream().map(cc -> cc.modInverse(this.n)).collect(Collectors.toList());

		List<BigInteger> ss = Lists.newLinkedList();
		for (int i = 0; i < sizeFull; i++) {
			BigInteger s = BigInteger.ONE;
			for (int j = 0; j < this.Ls.size(); j++) {
				if (checkBit(i, j)) {
					s = s.multiply(ccs.get(log_size - j - 1)).mod(this.n);
				} else {
					s = s.multiply(ccsInv.get(log_size - j - 1)).mod(this.n);
				}
			}
			ss.add(s);
		}

		// gs
		VectorB ss_gs = VectorB.from(ss.subList(0, this.gs.size()), this.n);
		VectorB gsExp = ss_gs.mulConstant(this.a).addConstant(z);
		Commitment gsSum = this.gs.mulBAndSum(gsExp);

		// hs
		VectorB ss_hs = ss_gs.inverse();
		VectorB subTerm = VectorB.zeros(this.N.intValue(), this.n);
		for (int j = 0; j < this.J.intValue(); j++) {
			subTerm = subTerm.append(twos.mulConstant(zs.get(j + 3)));
		}
		VectorB hsExp = ys.inverse().mul(ss_hs.mulConstant(this.b).sub(subTerm)).subConstant(z);
		Commitment hsSum = this.hs.mulBAndSum(hsExp);

		// pks
		VectorB ss_R = VectorB.from(ss.subList(0, this.N.intValue()), this.n);
		VectorB pksExp = ys.mulConstant(d).mul(ss_R.mulConstant(this.a).addConstant(z));
		Commitment pksSum = pksV.mulBAndSum(pksExp);

		// Qs
		VectorB QsExp = ys.mulConstant(ds.get(4)).mul(ss_R.mulConstant(this.a).addConstant(z));
		Commitment QsSum = QsV.mulBAndSum(QsExp);

		// tags
		VectorB tagsExp = ys.mul(ss_R.mulConstant(this.a).addConstant(z).mulConstant(ds.get(3)));
		Commitment tagsSum = tags1V.mulBAndSum(tagsExp);

		// ring commitments
		VectorB A_RsExp = ss_R.mulConstant(this.a).addConstant(z).mulConstant(ds.get(2));
		Commitment A_RsSum = A_RsV.mulBAndSum(A_RsExp);

		Commitment ret_compll = u.mul(this.a.multiply(this.b).mod(this.n)).add(gsSum).add(hsSum).add(pksSum).add(QsSum)
				.add(tagsSum).add(A_RsSum);

		if (!ret_comrr.equals(ret_compll)) {
			System.out.println("optimise false");
			return false;
		}

		long end = trackLegacyTiming ? System.nanoTime() : 0L;

		if (trackLegacyTiming && counter >= TestConstants.WARMUPS) {
			vtime += (end - start);
		}

		return true;
	}

	/**
	 * DLOG fields materialized by the original Java prototype.  Q_hat is an EC
	 * point here, while the paper's Table 3 includes its accumulator component
	 * in the separate RSA-equivalent subtotal.
	 */
	public int javaTranscriptDlogElementCount() {
		return javaTranscriptGroupElementCount() + javaTranscriptScalarCount();
	}

	public int javaTranscriptGroupElementCount() {
		return 5 + 2 * this.Ls.size();
	}

	public int javaTranscriptScalarCount() {
		return 7;
	}

	/** DLOG-only encoding; this deliberately excludes the external RSA proof. */
	public int javaTranscriptDlogSizeBytes() {
		return javaTranscriptGroupElementCount() * 33 + javaTranscriptScalarCount() * 32;
	}

	public List<Commitment> hashToPrimes() {

		BigInteger q = CommiterConfig.getInstance().getKey().getQ();

		ECCurve curve = new ECCurve.Fp(q, BigInteger.ZERO, BigInteger.valueOf(3), this.n, null);
		List<Commitment> qs = Lists.newLinkedList();
		for (int i = 0; i < this.Pks.size(); i++) {

			BigInteger x, y;

			x = HashUtils.hash(Arrays.asList(this.Pks.get(i))).mod(this.n);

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

	private static boolean isPower2(int n) {
		return n > 0 && (n & (n - 1)) == 0; // n is power of 2
	}

	private static int nextPower2(int n) {
		int count = 0;
		if (n > 0 && (n & (n - 1)) == 0)
			return n; // n is power of 2
		while (n != 0) {
			n >>= 1;
			count += 1;
		}
		return 1 << count;
	}

	private static boolean checkBit(int i, int j) {
		return ((i >> j) & 1) == 1;
	}
}
