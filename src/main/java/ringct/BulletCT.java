package ringct;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import com.google.common.collect.Lists;

import commitment.Commitment;
import structure.VectorB;
import structure.VectorP;
import utils.CryptoGenerator;
import utils.HashUtils;
import zkp.PedersenZKP;
import zkp.TestConstants;

public class BulletCT extends PedersenZKP {

	private static final long serialVersionUID = 1L;
	private VectorP gs, hs;
	private VectorP gks, hks;

	private List<Commitment> Pks, Tags;
	private List<Commitment> A_Ts;
	private List<Commitment> A_Rs;

	private BigInteger N; // ring size
	private BigInteger K; // number of secrets
	private BigInteger beta; // number of bits for range proofs
	private BigInteger J; // number of target commitments

	private Commitment B, C; // k of many, range, balance
	private Commitment T1, T2;
	private Commitment Y, F, Z, E; // tag proof
	private Commitment A, D; // key-binding (A), balance-masking (D)
	private Commitment M1, M2;

	private VectorB l, r; // zeta(x), eta(x)
	private VectorB tl, tr; // hide y_idxk

	private BigInteger hat_t, r_hatt, rbc; // tau_x, mu
	private BigInteger hat_m, r_hatm, ryl;
	private BigInteger v; // bal pf x
	private BigInteger w; // pk proof

	public static long counter;
	public static long ptime = 0;
	public static long vtime = 0;

	public BulletCT(VectorP gs, VectorP hs, VectorP gks, VectorP hks, int K, int J, int beta, List<Commitment> pks,
			List<Commitment> tags, List<Commitment> A_Rs, List<Commitment> A_Ts, List<BigInteger> sks,
			List<Integer> idx_ks, List<BigInteger> b, List<BigInteger> rSs, List<BigInteger> rTs) {
		if (gs.size() != hs.size() || b.size() != gs.size() || A_Rs.size() != pks.size() || sks.size() != pks.size()
				|| A_Ts.size() != J || idx_ks.size() != K || tags.size() != K || rTs.size() != J || rSs.size() != K) {
			System.out.println("size unequal");
			return;
		}
		
		boolean trackLegacyTiming = counter > 0;
		long start = trackLegacyTiming ? System.nanoTime() : 0L;

		int size = gs.size();
		this.gks = gks;
		this.hks = hks;
		this.gs = gs;
		this.hs = hs;

		this.Pks = pks;
		this.Tags = tags;
		this.N = BigInteger.valueOf(pks.size());
		this.K = BigInteger.valueOf(K);
		this.J = BigInteger.valueOf(A_Ts.size());
		this.beta = BigInteger.valueOf(beta);

		this.A_Rs = A_Rs;
		this.A_Ts = A_Ts;

		VectorP pksV = VectorP.from(pks);
		VectorB sksV = VectorB.from(idx_ks.stream().map(sks::get).collect(Collectors.toList()), this.n);
		VectorP tagsV = VectorP.from(tags);
		VectorP A_RsV = VectorP.from(A_Rs);
		VectorB rSsB = VectorB.from(rSs, this.n);
		VectorB rTsB = VectorB.from(rTs, this.n);

		VectorB b0s = VectorB.from(b, this.n);
		VectorB b1s = b0s.subConstant(BigInteger.ONE);
		VectorB r0s = VectorB.randoms(size, this.n);
		VectorB r1s = VectorB.randoms(size, this.n);
		// tag proof randomness
		VectorB r_tls = VectorB.randoms(K, this.n);
		VectorB r_trs = VectorB.randoms(K, this.n);

		BigInteger rb = CryptoGenerator.getRandomModQ(this.n);
		BigInteger rc = CryptoGenerator.getRandomModQ(this.n);
		BigInteger rt1 = CryptoGenerator.getRandomModQ(this.n); // tau1
		BigInteger rt2 = CryptoGenerator.getRandomModQ(this.n); // tau2
		BigInteger rf = CryptoGenerator.getRandomModQ(this.n);
		BigInteger rw = CryptoGenerator.getRandomModQ(this.n);
		BigInteger ry = CryptoGenerator.getRandomModQ(this.n);
		BigInteger rz = CryptoGenerator.getRandomModQ(this.n);
		BigInteger rl = CryptoGenerator.getRandomModQ(this.n);
		BigInteger rm1 = CryptoGenerator.getRandomModQ(this.n);
		BigInteger rm2 = CryptoGenerator.getRandomModQ(this.n);

		this.B = this.gs.mulBAndSum(b0s).add(this.hs.mulBAndSum(b1s)).add(this.commiter.mulHA(rb));

		// plain masking commitment before any challenge (revised protocol):
		// binds r0/r1 to the g/h bases only, so A can later bind keys to tau
		this.C = this.gs.mulBAndSum(r0s).add(this.hs.mulBAndSum(r1s)).add(this.commiter.mulHA(rc));

		// challenge y, C committed before it; A and F after it
		BigInteger y = HashUtils.hash(this.Pks, this.B, this.C).mod(this.n);
		VectorB ys = VectorB.powerNWithSeed(size, y, y, this.n); // (y^1, y^2, y^3, ...y^{size})
		VectorB y_idxk = VectorB.from(idx_ks.stream().map(idx -> ys.getList().get(idx)).collect(Collectors.toList()),
				this.n);

		BigInteger t2 = r0s.innerProd(ys.mul(r1s)).mod(this.n);
		this.T2 = this.commiter.commitToA(t2, rt2);

		// A binds every public key to generator tau: prod P_i^{y^i r0_i} . tau^{-rw}
		this.A = pksV.mulBAndSum(ys.mul(r0s)).add(this.commiter.mulG(rw.negate().mod(this.n)));
		this.Y = gks.mulBAndSum(y_idxk).add(this.commiter.mulHA(ry));
		// F binds every tag to generator eta: prod T_k^{r_v_k} . eta^{-rw}
		this.F = tagsV.mulBAndSum(r_tls).add(this.commiter.mulTag(rw.negate().mod(this.n)));

		// challenge z, A and F committed before it
		BigInteger z = HashUtils.hash(Arrays.asList(this.T2, this.A, this.Y, this.F), y).mod(this.n);
		List<BigInteger> zs = VectorB.powerN(this.J.intValue() + 4, z, this.n).getList(); // (1, z^1, z^2, z^3,
																							// ...z^{J+3})
		VectorB y_idxk_z = y_idxk.addConstant(z);
		VectorB y_idxk_z_inv = y_idxk_z.inverse();
		VectorB ys_z_inv = ys.addConstant(z).inverse().subVector(0, this.N.intValue());

		VectorB twos = VectorB.powerN(this.beta.intValue(), BigInteger.valueOf(2), this.n); // (1, 2^1, 2^2,
																							// .2^{beta-1})
		BigInteger t1 = (b0s.subConstant(z)).innerProd(ys.mul(r1s)).mod(this.n);
		t1 = t1.add(r0s.innerProd(ys.mul(b1s.addConstant(z)))).mod(this.n);
		VectorB eta_term = VectorB.ones(this.N.intValue(), this.n).mulConstant(zs.get(2));
		for (int j = 0; j < this.J.intValue(); j++) {
			eta_term = eta_term.append(twos.mulConstant(zs.get(j + 3)));
		}
		t1 = t1.add(eta_term.innerProd(r0s)).mod(this.n);
		this.T1 = this.commiter.commitToA(t1, rt1);

		this.Z = hks.mulBAndSum(y_idxk_z_inv).add(this.commiter.mulHA(rz));

		// challenge d
		BigInteger d = HashUtils.hash(Arrays.asList(this.T1, this.Z), z).mod(this.n);
		List<BigInteger> ds = VectorB.powerN(5, d, this.n).getList(); // (1, d, d^2, ... d^4)

		// D masks the balance folding (relocated from the old mixed-base C)
		this.D = A_RsV.mulBAndSum(r0s.mulConstant(ds.get(2)))
				.add(this.commiter.mulHA(rf.multiply(ds.get(2)).mod(this.n)));

		// E revised: plain g_k base, h_k^{d r_f}, epsilon coupling d^2
		this.E = gks.mulBAndSum(r_tls).add(hks.mulBAndSum(r_trs.mulConstant(d))).add(this.commiter.mulHA(rl));
		BigInteger epPow = r_trs.sum().subtract(r0s.subVector(0, this.N.intValue()).mul(ys_z_inv).sum()).mod(this.n);
		this.E = this.E.add(this.commiter.mulEp(epPow.multiply(ds.get(2)).mod(this.n)));

		// challenge c, M1 & M2 for tag proof
		BigInteger c = HashUtils.hash(Arrays.asList(this.D, this.E), d).mod(this.n);
		VectorB cs = VectorB.powerNWithSeed(this.K.intValue(), c, c, this.n); // (c^1, c^2, c^3, ...c^{K})
		BigInteger m1 = cs.mul(r_trs.mul(y_idxk_z).add(r_tls.mul(y_idxk_z_inv))).sum();
		BigInteger m2 = cs.mul(r_tls).mul(r_trs).sum();
		this.M1 = this.commiter.commitToA(m1, rm1);
		this.M2 = this.commiter.commitToA(m2, rm2);

		// challenge x
		BigInteger x = HashUtils.hash(Arrays.asList(this.M1, this.M2), c).mod(this.n);
		BigInteger x2 = x.multiply(x).mod(this.n);

		// zeta, eta
		this.l = b0s.subConstant(z).add(r0s.mulConstant(x));
		this.r = ys.mul(b1s.addConstant(z).add(r1s.mulConstant(x))).add(eta_term);
		this.hat_t = this.l.innerProd(this.r).mod(this.n);
		this.r_hatt = rt1.multiply(x).add(rt2.multiply(x2)).mod(this.n);
		this.r_hatt = this.r_hatt.add(rTsB.innerProd(VectorB.from(zs.subList(3, zs.size() - 1), this.n))).mod(this.n);
		this.rbc = rb.add(rc.multiply(x)).mod(this.n);

		// tag_l, tag_r
		this.tl = y_idxk_z.add(r_tls.mulConstant(x)).mul(cs);
		this.tr = y_idxk_z_inv.add(r_trs.mulConstant(x));
		this.hat_m = this.tl.innerProd(this.tr).mod(this.n);
		this.r_hatm = rm1.multiply(x).add(rm2.multiply(x2)).mod(this.n);
		this.ryl = ry.add(rl.multiply(x)).add(rz.multiply(d)).mod(this.n);

		// sum of src secrets
		this.w = sksV.innerProd(y_idxk).add(rw.multiply(x)).mod(this.n); // fs

		// balance proof
		this.v = rTsB.sum().subtract(rSsB.sum()).add(rf.multiply(x)).mod(this.n);

		// challenge e (combine 2 pairs of vectors)
		BigInteger e = HashUtils.hash(x).mod(this.n);
		VectorP eps = VectorP.from(IntStream.range(0, this.N.intValue()).mapToObj(i -> this.commiter.getEp())
				.collect(Collectors.toList()));
		// combined ring base: (g_i . P_i^{y^i e} . A_R_i^{d^2} . eps^{-d^2 (y^i+z)^{-1} e})
		VectorP gs_ = this.gs.addP(pksV.mulB(ys.mulConstant(e)).padZeros(size))
				.addP(A_RsV.mulB(ds.get(2)).padZeros(size))
				.addP(eps.mulB(ys_z_inv.mulConstant(ds.get(2).negate().multiply(e).mod(this.n))).padZeros(size));
		VectorP hs_ = this.hs.mulB(ys.inverse());
		// tag base: (g_k . T_k^e)^{c^{-k}}
		VectorP gts = gks.addP(tagsV.mulB(e)).mulB(cs.inverse());
		VectorP hts = this.hks.mulB(d).addP(eps.mulB(ds.get(2)));

		Commitment u = this.commiter.mulG(e);

		int paddedSize = nextPower2(gs_.size() + gts.size());

		VectorP gs_comp = gs_.append(gts).padZeros(paddedSize);
		VectorP hs_comp = hs_.append(hts.mulB(e)).padZeros(paddedSize);
		VectorB l_comp = this.l.append(this.tl.mulConstant(e)).padZeros(paddedSize);
		VectorB r_comp = this.r.append(this.tr).padZeros(paddedSize);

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

		int size = this.gs.size();
		VectorP A_TsV = VectorP.from(this.A_Ts);
		VectorP A_RsV = VectorP.from(this.A_Rs);
		VectorP pksV = VectorP.from(this.Pks);
		VectorP tagsV = VectorP.from(this.Tags);

		BigInteger y = HashUtils.hash(this.Pks, this.B, this.C).mod(this.n);
		VectorB ys = VectorB.powerNWithSeed(size, y, y, this.n); // (y^1, y^2, y^3, ...y^{size})
		BigInteger z = HashUtils.hash(Arrays.asList(this.T2, this.A, this.Y, this.F), y).mod(this.n);
		List<BigInteger> zs = VectorB.powerN(this.J.intValue() + 4, z, this.n).getList(); // (1, z^1, z^2, z^3,
																							// ...z^{J+3})
		VectorB twos = VectorB.powerN(this.beta.intValue(), BigInteger.valueOf(2), this.n); // (1, 2^1, 2^2,
																							// .2^{beta-1})
		BigInteger d = HashUtils.hash(Arrays.asList(this.T1, this.Z), z).mod(this.n);
		List<BigInteger> ds = VectorB.powerN(5, d, this.n).getList(); // (1, d, d^2, ... d^4)
		BigInteger c = HashUtils.hash(Arrays.asList(this.D, this.E), d).mod(this.n);
		VectorB cs = VectorB.powerNWithSeed(this.K.intValue(), c, c, this.n); // (c^1, c^2, c^3, ...c^{K})
		VectorB ys_z_inv = ys.addConstant(z).inverse().subVector(0, this.N.intValue());

		// challenge x
		BigInteger x = HashUtils.hash(Arrays.asList(this.M1, this.M2), c).mod(this.n);
		BigInteger x2 = x.multiply(x).mod(this.n);

		BigInteger fones = VectorB.ones(size, this.n).innerProd(ys).mod(this.n);
		BigInteger twobetas = twos.innerProd(VectorB.ones(this.beta.intValue(), this.n)).mod(this.n);
		BigInteger zsum = zs.subList(4, zs.size()).stream().reduce(BigInteger.ZERO, BigInteger::add).mod(this.n);

		BigInteger delta = (z.subtract(zs.get(2))).multiply(fones).mod(this.n);
		delta = delta.subtract(zs.get(3).multiply(this.N)).mod(this.n);
		delta = delta.subtract(zsum.multiply(twobetas)).mod(this.n);

		Commitment ret1_l = this.commiter.commitToA(this.hat_t, this.r_hatt);
		Commitment ret1_r = this.commiter.mulGA(delta.add(zs.get(2).multiply(this.K)).mod(this.n));
		ret1_r = ret1_r.add(A_TsV.mulBAndSum(VectorB.from(zs.subList(3, zs.size() - 1), this.n)));
		ret1_r = ret1_r.add(this.T1.mul(x)).add(this.T2.mul(x2));

		if (!ret1_l.equals(ret1_r)) {
			System.out.println("ret1_l != ret1_r");
			return false;
		}

		Commitment ret3_l = this.commiter.commitToA(this.hat_m, this.r_hatm);
		Commitment ret3_r = this.commiter.mulGA(cs.sum()).add(this.M1.mul(x)).add(this.M2.mul(x2));

		if (!ret3_l.equals(ret3_r)) {
			System.out.println("ret3_l != ret3_r");
			return false;
		}

		// challenge e (combine 2 pairs of vectors)
		BigInteger e = HashUtils.hash(x).mod(this.n);
		Commitment u = this.commiter.mulG(e);

		Commitment ret2_rr = this.B.add(this.C.mul(x))
				.add(this.A.mul(x.multiply(e).mod(this.n)))
				.add(this.commiter.mulG(this.w.multiply(e).mod(this.n)))
				.add(this.D.mul(x))
				.add(A_TsV.mulBAndSum(VectorB.ones(this.J.intValue(), this.n).mulConstant(ds.get(2))))
				.sub(this.commiter.mulHA(this.rbc)).sub(this.commiter.mulHA(this.v.multiply(ds.get(2)).mod(this.n)));

		BigInteger epPow_r = ys_z_inv.sum().multiply(ds.get(2)).multiply(z).mod(this.n);

		Commitment ret4_rr = this.E.mul(x).add(this.F.mul(x.multiply(e).mod(this.n)))
				.add(this.commiter.mulTag(this.w.multiply(e).mod(this.n))).add(this.Y)
				.add(this.Z.mul(d)).add(this.commiter.mulEp(epPow_r)).sub(this.commiter.mulHA(this.ryl));

		Commitment ret_comrr = ret2_rr.add(ret4_rr.mul(e))
				.add(u.mul(this.hat_t.add(this.hat_m.multiply(e)).mod(this.n)));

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
		VectorB ss_gs = VectorB.from(ss.subList(0, size), this.n);
		VectorB gsExp = ss_gs.mulConstant(this.a).addConstant(z);
		Commitment gsSum = this.gs.mulBAndSum(gsExp);

		// hs
		VectorB ss_hs = ss_gs.inverse();
		VectorB subTerm = VectorB.constant(this.N.intValue(), zs.get(2), this.n);
		for (int j = 0; j < this.J.intValue(); j++) {
			subTerm = subTerm.append(twos.mulConstant(zs.get(j + 3)));
		}
		VectorB hsExp = ys.inverse().mul(ss_hs.mulConstant(this.b).sub(subTerm)).subConstant(z);
		Commitment hsSum = this.hs.mulBAndSum(hsExp);

		// pks
		VectorB ss_R = VectorB.from(ss.subList(0, this.N.intValue()), this.n);
		VectorB pksExp = ys.mulConstant(e).mul(ss_R.mulConstant(this.a).addConstant(z));
		Commitment pksSum = pksV.mulBAndSum(pksExp);

		// ring commitment
		VectorB A_RsExp = ss_R.mulConstant(this.a).addConstant(z).mulConstant(ds.get(2));
		Commitment A_RsSum = A_RsV.mulBAndSum(A_RsExp);

		VectorB ss_tV = VectorB.from(ss.subList(size, size + this.K.intValue()), this.n);
		VectorB gtsExp = cs.inverse().mul(ss_tV.mulConstant(this.a)).subConstant(z.multiply(e).mod(this.n));
		VectorB htsExp = ss_tV.inverse().mulConstant(e.multiply(this.b).mod(this.n));

		// gks
		Commitment gksSum = this.gks.mulBAndSum(gtsExp);

		// tags
		Commitment tagsSum = tagsV.mulBAndSum(gtsExp.mulConstant(e));

		// hks
		Commitment hksSum = this.hks.mulBAndSum(htsExp.mulConstant(d));

		// epsilon
		Commitment EpsSum = this.commiter.getEp()
				.mul(ys_z_inv.mulConstant(ds.get(2).negate().multiply(e).multiply(this.a)).innerProd(ss_R)
						.add(htsExp.mulConstant(ds.get(2)).sum()).mod(this.n));

		Commitment ret_compll = u.mul(this.a.multiply(this.b).mod(this.n)).add(gksSum).add(tagsSum).add(hksSum)
				.add(pksSum).add(A_RsSum).add(EpsSum).add(gsSum).add(hsSum);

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

	/** Number of DLOG group and scalar fields in the materialized proof. */
	public int proofElementCount() {
		return proofGroupElementCount() + proofScalarCount();
	}

	public int proofGroupElementCount() {
		return 12 + 2 * this.Ls.size();
	}

	public int proofScalarCount() {
		return 10;
	}

	/** Compressed-point encoding (33 bytes/point, 32 bytes/scalar). */
	public int proofSizeBytes() {
		return proofGroupElementCount() * 33 + proofScalarCount() * 32;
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
