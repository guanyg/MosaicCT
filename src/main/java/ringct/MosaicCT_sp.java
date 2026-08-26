package ringct;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.bouncycastle.math.ec.ECCurve;

import commitment.BouncyCommitment;
import commitment.Commitment;
import config.BouncyKey;
import config.CommiterConfig;
import structure.VectorB;
import structure.VectorP;
import utils.HashUtils;
import zkp.PedersenZKP;

/**
 * Secure single-prover MosaicCT composition.
 *
 * <p>The transcript implements a SwiftRange-style exact-K membership proof,
 * BulletCT's reciprocal/tag association proof converted to a quadratic SR
 * relation, a linear balance relation, and SwiftRange's aggregate range
 * relation. All relations share the final mask and one adapted SwiftRange
 * compression, with late random batching coefficients separating the roots.
 *
 * <p>Transcript: (B0,Q) -> (y,eK) -> (F,Y) -> z -> Z -> c -> (M1,M2) -> d
 * -> QA -> eA -> (E,Fbal,TA) -> r -> lambda -> x -> compression rounds.
 */
public final class MosaicCT_sp extends PedersenZKP {

	private static final long serialVersionUID = 2L;
	private static final BigInteger TWO = BigInteger.valueOf(2);
	private static final BigInteger FOUR = BigInteger.valueOf(4);

	private final VectorP ringGenerators;
	private final VectorP tagGeneratorsG;
	private final VectorP tagGeneratorsH;
	private final VectorP rangeGenerators;
	private final List<Commitment> publicKeys;
	private final List<Commitment> tags;
	private final List<Commitment> ringAmounts;
	private final List<Commitment> targetAmounts;
	private final int ringSize;
	private final int tagCount;
	private final int targetCount;
	private final int beta;

	private final Commitment kappa;
	private final Commitment epsilon;
	private final Commitment gamma;
	private final Commitment delta;

	private final Commitment B0;
	private final Commitment Q;
	private final Commitment F;
	private final Commitment Y;
	private final Commitment FT;
	private final Commitment Z;
	private final Commitment M1;
	private final Commitment M2;
	private final Commitment E;
	private final Commitment Fbal;
	private final Commitment QA;
	private final Commitment TA;

	private final List<Commitment> compressionA = new ArrayList<>();
	private final List<Commitment> compressionB = new ArrayList<>();
	private final List<Commitment> compressionD = new ArrayList<>();
	private final List<Commitment> compressionE = new ArrayList<>();
	/** Peeled scalars in compression-round order; null for rounds without a peel. */
	private final List<BigInteger> compressionPeel = new ArrayList<>();
	private final VectorB compressedZ;

	private final BigInteger w;
	private final BigInteger sK;
	private final BigInteger xiBalance;
	private final BigInteger sRange;
	private final BigInteger rHatM;
	private final BigInteger rS;

	public MosaicCT_sp(VectorP ringGenerators, VectorP tagGeneratorsG,
			VectorP tagGeneratorsH, VectorP rangeGenerators,
			List<Commitment> publicKeys, List<Commitment> tags,
			List<Commitment> ringAmounts, List<Commitment> targetAmounts,
			List<BigInteger> secretKeys, List<Integer> secretIndices,
			List<BigInteger> targetValues, List<BigInteger> selectedRingBlindings,
			List<BigInteger> targetBlindings, int beta) {
		validateInputs(ringGenerators, tagGeneratorsG, tagGeneratorsH, rangeGenerators,
				publicKeys, tags, ringAmounts, targetAmounts, secretKeys, secretIndices,
				targetValues, selectedRingBlindings, targetBlindings, beta);
		this.ringGenerators = ringGenerators;
		this.tagGeneratorsG = tagGeneratorsG;
		this.tagGeneratorsH = tagGeneratorsH;
		this.rangeGenerators = rangeGenerators;
		this.publicKeys = new ArrayList<>(publicKeys);
		this.tags = new ArrayList<>(tags);
		this.ringAmounts = new ArrayList<>(ringAmounts);
		this.targetAmounts = new ArrayList<>(targetAmounts);
		this.ringSize = publicKeys.size();
		this.tagCount = tags.size();
		this.targetCount = targetAmounts.size();
		this.beta = beta;

		this.kappa = auxiliaryBase("MosaicCT_sp/v2/kappa");
		this.epsilon = auxiliaryBase("MosaicCT_sp/v2/epsilon");
		this.gamma = auxiliaryBase("MosaicCT_sp/v2/gamma");
		this.delta = this.commiter.mulHA(BigInteger.ONE);

		VectorB selection = selectionVector(this.ringSize, secretIndices);
		VectorB amountBits = amountBits(targetValues, beta);
		VectorB ringMask = VectorB.randoms(this.ringSize, this.n);
		VectorB rangeMask = VectorB.randoms(this.targetCount * this.beta, this.n);
		VectorB tagMaskV = VectorB.randoms(this.tagCount, this.n);
		VectorB tagMaskF = VectorB.randoms(this.tagCount, this.n);

		BigInteger rB = this.commiter.rand();
		BigInteger rQ = this.commiter.rand();
		BigInteger rQA = this.commiter.rand();
		BigInteger rF = this.commiter.rand();
		BigInteger rW = this.commiter.rand();
		BigInteger rY = this.commiter.rand();
		BigInteger rZ = this.commiter.rand();
		BigInteger rM1 = this.commiter.rand();
		BigInteger rM2 = this.commiter.rand();
		BigInteger rE = this.commiter.rand();
		BigInteger rBalance = this.commiter.rand();
		BigInteger rRange = this.commiter.rand();

		this.B0 = rho(rB).add(this.ringGenerators.mulBAndSum(selection));
		this.Q = rho(rQ)
				.add(this.ringGenerators.mulBAndSum(ringMask.mul(ringMask).negate()));

		List<Commitment> statement = statement();
		BigInteger context = HashUtils.hash(BigInteger.valueOf(this.ringSize),
				BigInteger.valueOf(this.tagCount), BigInteger.valueOf(this.targetCount),
				BigInteger.valueOf(this.beta)).mod(this.n);
		BigInteger y = challenge("MosaicCT_sp/v2/y", context, statement, this.B0, this.Q);
		BigInteger eK = challenge("MosaicCT_sp/v2/eK", y, null);
		VectorB yPowers = VectorB.powerNWithSeed(this.ringSize, y, y, this.n);
		VectorB selectedY = VectorB.from(select(yPowers.getList(), secretIndices), this.n);
		VectorB selectedSecrets = VectorB.from(select(secretKeys, secretIndices), this.n);
		BigInteger w0 = selectedY.innerProd(selectedSecrets);

		VectorB membershipLinear = selection.mulConstant(TWO.negate())
				.addConstant(BigInteger.ONE.add(eK));
		this.F = rho(rF)
				.add(this.kappa.mul(ringMask.sum()))
				.add(this.ringGenerators.mulBAndSum(membershipLinear.mul(ringMask)))
				.add(VectorP.from(this.publicKeys).mulBAndSum(
						yPowers.mul(ringMask).mulConstant(eK)))
				.add(this.commiter.mulG(eK.multiply(rW).negate().mod(this.n)));
		this.Y = this.tagGeneratorsG.mulBAndSum(selectedY).add(this.delta.mul(rY));
		// FT binds every tag to the generator eta: prod T_u^{mV_u} . eta^{-rw}
		this.FT = VectorP.from(this.tags).mulBAndSum(tagMaskV)
				.add(this.commiter.mulTag(rW.negate().mod(this.n)));

		BigInteger z = challengeAvoidingPoles("MosaicCT_sp/v2/z", eK, yPowers,
				this.F, this.Y, this.FT);
		VectorB selectedShifted = selectedY.addConstant(z);
		VectorB selectedInverse = selectedShifted.inverse();
		VectorB ringInverse = yPowers.addConstant(z).inverse();
		this.Z = this.tagGeneratorsH.mulBAndSum(selectedInverse).add(this.delta.mul(rZ));

		BigInteger c = challenge("MosaicCT_sp/v2/c", z, null, this.Z);
		VectorB cPowers = VectorB.powerNWithSeed(this.tagCount, c, c, this.n);
		BigInteger m1 = cPowers.mul(
				tagMaskF.mul(selectedShifted).add(tagMaskV.mul(selectedInverse))).sum();
		BigInteger m2 = cPowers.mul(tagMaskV).mul(tagMaskF).sum();
		this.M1 = this.gamma.mul(m1).add(this.delta.mul(rM1));
		this.M2 = this.gamma.mul(m2).add(this.delta.mul(rM2));

		BigInteger d = challenge("MosaicCT_sp/v2/d", c, null, this.M1, this.M2);
		BigInteger d2 = d.multiply(d).mod(this.n);
		this.QA = this.delta.mul(rQA)
				.add(this.rangeGenerators.mulBAndSum(rangeMask.mul(rangeMask).negate()));
		BigInteger eA = challenge("MosaicCT_sp/v3/eA", d, null, this.QA);
		VectorB eAPowers = VectorB.powerNWithSeed(this.targetCount, eA, eA, this.n);
		VectorB rangeWeights = rangeWeights(eAPowers, this.beta);

		BigInteger epsilonMask = tagMaskF.sum().subtract(ringMask.innerProd(ringInverse)).mod(this.n);
		this.E = this.tagGeneratorsG.mulBAndSum(tagMaskV)
				.add(this.tagGeneratorsH.mulBAndSum(tagMaskF.mulConstant(d)))
				.add(this.delta.mul(rE))
				.add(this.epsilon.mul(d2.multiply(epsilonMask).mod(this.n)));

		this.Fbal = VectorP.from(this.ringAmounts)
				.mulBAndSum(ringMask.mulConstant(d))
				.add(this.delta.mul(d.multiply(rBalance).mod(this.n)));
		VectorB oneMinusTwoBits = amountBits.mulConstant(TWO.negate()).addConstant(BigInteger.ONE);
		this.TA = this.delta.mul(rRange)
				.add(this.commiter.mulGA(rangeWeights.innerProd(rangeMask)))
				.add(this.rangeGenerators.mulBAndSum(oneMinusTwoBits.mul(rangeMask)));

		BigInteger r = challenge("MosaicCT_sp/v3/r", eA, null,
				this.E, this.Fbal, this.TA);
		BigInteger r2 = r.multiply(r).mod(this.n);
		VectorB zetaRing = selection.add(ringMask.mulConstant(r));
		VectorB zetaRange = amountBits.add(rangeMask.mulConstant(r));
		VectorB tagV = cPowers.mul(selectedShifted.add(tagMaskV.mulConstant(r)));
		VectorB tagF = selectedInverse.add(tagMaskF.mulConstant(r));
		VectorB tagP = tagV.add(tagF);
		VectorB tagQ = tagV.sub(tagF);

		this.w = w0.add(rW.multiply(r)).mod(this.n);
		this.sK = eK.multiply(rB).add(r.multiply(rF)).add(r2.multiply(rQ)).mod(this.n);
		this.xiBalance = sum(targetBlindings).subtract(sum(selectedRingBlindings))
				.add(r.multiply(rBalance)).mod(this.n);
		this.sRange = eAPowers.innerProd(VectorB.from(targetBlindings, this.n))
				.add(r.multiply(rRange)).add(r2.multiply(rQA)).mod(this.n);
		this.rHatM = rM1.multiply(r).add(rM2.multiply(r2)).mod(this.n);
		this.rS = rY.add(r.multiply(rE)).add(d.multiply(rZ)).mod(this.n);

		BigInteger lambda = scalarChallenge("MosaicCT_sp/v2/lambda", r,
				this.w, this.sK, this.xiBalance, this.sRange, this.rHatM, this.rS);
		BigInteger x = scalarChallenge("MosaicCT_sp/v2/x", lambda,
				this.w, this.sK, this.xiBalance, this.sRange, this.rHatM, this.rS);

		VectorP membershipH = membershipH(eK, yPowers);
		VectorP balanceH = VectorP.from(this.ringAmounts).mulB(d);
		VectorP ringCoupling = ringCoupling(d2, ringInverse);
		VectorP rangeH = rangeH(rangeWeights);
		VectorP tagG = this.tagGeneratorsG.addP(VectorP.from(this.tags).mulB(x))
				.mulB(cPowers.inverse());
		VectorP tagH = this.tagGeneratorsH.mulB(d)
				.addP(repeated(this.epsilon, this.tagCount).mulB(d2));
		BigInteger inverseTwo = TWO.modInverse(this.n);
		BigInteger inverseFour = FOUR.modInverse(this.n);
		VectorP hP = tagG.mulB(inverseTwo).addP(tagH.mulB(inverseTwo));
		VectorP hQ = tagG.mulB(inverseTwo)
				.addP(tagH.mulB(inverseTwo.negate().mod(this.n)));
		VectorP gP = repeated(this.gamma, this.tagCount)
				.mulB(lambda.multiply(inverseFour).negate().mod(this.n));
		VectorP gQ = repeated(this.gamma, this.tagCount)
				.mulB(lambda.multiply(inverseFour).mod(this.n));

		BigInteger x2 = x.multiply(x).mod(this.n);
		BigInteger x3 = x2.multiply(x).mod(this.n);
		VectorP compressionH = membershipH.mulB(x).addP(balanceH.mulB(x2)).addP(ringCoupling)
				.append(rangeH.mulB(x3)).append(hP).append(hQ);
		VectorP compressionG = this.ringGenerators.mulB(x)
				.append(this.rangeGenerators.mulB(x3)).append(gP).append(gQ);
		VectorB compressionWitness = zetaRing.append(zetaRange).append(tagP).append(tagQ);
		Commitment compressionInput = buildRight(ringInverse, cPowers, eK, z, d,
				eAPowers, r, lambda, x);
		this.compressedZ = compress(compressionG, compressionH, compressionWitness,
				compressionInput, x);
	}

	@Override
	public boolean verify() {
		List<Commitment> statement = statement();
		BigInteger context = HashUtils.hash(BigInteger.valueOf(this.ringSize),
				BigInteger.valueOf(this.tagCount), BigInteger.valueOf(this.targetCount),
				BigInteger.valueOf(this.beta)).mod(this.n);
		BigInteger y = challenge("MosaicCT_sp/v2/y", context, statement, this.B0, this.Q);
		BigInteger eK = challenge("MosaicCT_sp/v2/eK", y, null);
		VectorB yPowers = VectorB.powerNWithSeed(this.ringSize, y, y, this.n);
		BigInteger z = challengeAvoidingPoles("MosaicCT_sp/v2/z", eK, yPowers,
				this.F, this.Y, this.FT);
		VectorB ringInverse = yPowers.addConstant(z).inverse();
		BigInteger c = challenge("MosaicCT_sp/v2/c", z, null, this.Z);
		VectorB cPowers = VectorB.powerNWithSeed(this.tagCount, c, c, this.n);
		BigInteger d = challenge("MosaicCT_sp/v2/d", c, null, this.M1, this.M2);
		BigInteger eA = challenge("MosaicCT_sp/v3/eA", d, null, this.QA);
		VectorB eAPowers = VectorB.powerNWithSeed(this.targetCount, eA, eA, this.n);
		VectorB rangeWeights = rangeWeights(eAPowers, this.beta);
		BigInteger r = challenge("MosaicCT_sp/v3/r", eA, null,
				this.E, this.Fbal, this.TA);
		BigInteger lambda = scalarChallenge("MosaicCT_sp/v2/lambda", r,
				this.w, this.sK, this.xiBalance, this.sRange, this.rHatM, this.rS);
		BigInteger x = scalarChallenge("MosaicCT_sp/v2/x", lambda,
				this.w, this.sK, this.xiBalance, this.sRange, this.rHatM, this.rS);

		Commitment compressionInput = buildRight(ringInverse, cPowers, eK, z, d,
				eAPowers, r, lambda, x);
		List<BigInteger> challengeInverses = new ArrayList<>();
		for (int round = 0; round < this.compressionA.size(); round++) {
			Commitment aRound = this.compressionA.get(round);
			Commitment bRound = this.compressionB.get(round);
			Commitment dRound = this.compressionD.get(round);
			Commitment eRound = this.compressionE.get(round);
			BigInteger peeled = round < this.compressionPeel.size()
					? this.compressionPeel.get(round) : null;
			BigInteger challenge = compressionChallenge(round, x, peeled, compressionInput,
					aRound, bRound, dRound, eRound);
			BigInteger inverse = challenge.modInverse(this.n);
			challengeInverses.add(inverse);
			compressionInput = aRound.mul(inverse.multiply(inverse).mod(this.n))
					.add(bRound.mul(inverse)).add(compressionInput)
					.add(dRound.mul(challenge))
					.add(eRound.mul(challenge.multiply(challenge).mod(this.n)));
		}

		Commitment finalLeft = optimizedCompressionLeft(challengeInverses, yPowers,
				ringInverse, cPowers, rangeWeights, eK, d, lambda, x);
		return finalLeft.equals(compressionInput);
	}

	/** Delayed exponent aggregation on original, unpadded base families. */
	private Commitment optimizedCompressionLeft(List<BigInteger> challengeInverses,
			VectorB yPowers, VectorB ringInverse, VectorB cPowers,
			VectorB rangeWeights, BigInteger eK, BigInteger d,
			BigInteger lambda, BigInteger x) {
		int totalSize = compressionDimension();
		/* Simulate the peel-and-fold schedule to recover, for every original
		 * coordinate, its accumulated exponent in the final compressed relation.
		 * Peeled coordinates contribute their explicit h^{z} g^{-z^2} factor;
		 * surviving coordinates fold toward the terminal vector. */
		BigInteger[] hExp = new BigInteger[totalSize];
		BigInteger[] gExp = new BigInteger[totalSize];
		int[] position = new int[totalSize];
		BigInteger[] hScale = new BigInteger[totalSize];
		BigInteger[] gScale = new BigInteger[totalSize];
		for (int i = 0; i < totalSize; i++) {
			hExp[i] = BigInteger.ZERO;
			gExp[i] = BigInteger.ZERO;
			position[i] = i;
			hScale[i] = BigInteger.ONE;
			gScale[i] = BigInteger.ONE;
		}
		int size = totalSize;
		for (int round = 0; round < challengeInverses.size(); round++) {
			BigInteger inverse = challengeInverses.get(round);
			BigInteger peeled = round < this.compressionPeel.size()
					? this.compressionPeel.get(round) : null;
			if (peeled != null) {
				BigInteger zs2 = peeled.multiply(peeled).mod(this.n);
				for (int i = 0; i < totalSize; i++) {
					if (position[i] == 0) {
						hExp[i] = hExp[i].add(hScale[i].multiply(peeled)).mod(this.n);
						gExp[i] = gExp[i].subtract(gScale[i].multiply(zs2)).mod(this.n);
						position[i] = -1;
					} else if (position[i] > 0) {
						position[i] = position[i] - 1;
					}
				}
				size -= 1;
			}
			int half = size / 2;
			for (int i = 0; i < totalSize; i++) {
				if (position[i] >= half) {
					hScale[i] = hScale[i].multiply(inverse).mod(this.n);
					gScale[i] = gScale[i].multiply(inverse).multiply(inverse).mod(this.n);
					position[i] = position[i] - half;
				}
			}
			size = half;
		}
		List<BigInteger> hExponents = new ArrayList<>(totalSize);
		List<BigInteger> gExponents = new ArrayList<>(totalSize);
		for (int i = 0; i < totalSize; i++) {
			if (position[i] >= 0) {
				BigInteger leaf = this.compressedZ.getList().get(position[i]);
				hExp[i] = hExp[i].add(hScale[i].multiply(leaf)).mod(this.n);
				gExp[i] = gExp[i].subtract(gScale[i].multiply(leaf).multiply(leaf)).mod(this.n);
			}
			hExponents.add(hExp[i]);
			gExponents.add(gExp[i]);
		}

		VectorB hAll = VectorB.from(hExponents, this.n);
		VectorB gAll = VectorB.from(gExponents, this.n);
		int ringEnd = this.ringSize;
		int rangeEnd = ringEnd + this.targetCount * this.beta;
		int pEnd = rangeEnd + this.tagCount;
		int qEnd = pEnd + this.tagCount;
		VectorB hRing = hAll.subVector(0, ringEnd);
		VectorB gRing = gAll.subVector(0, ringEnd);
		VectorB hRange = hAll.subVector(ringEnd, rangeEnd);
		VectorB gRange = gAll.subVector(ringEnd, rangeEnd);
		VectorB hP = hAll.subVector(rangeEnd, pEnd);
		VectorB gP = gAll.subVector(rangeEnd, pEnd);
		VectorB hQ = hAll.subVector(pEnd, qEnd);
		VectorB gQ = gAll.subVector(pEnd, qEnd);

		Commitment result = this.ringGenerators.mulBAndSum(
				hRing.mulConstant(x.multiply(BigInteger.ONE.add(eK))).add(gRing.mulConstant(x)))
				.add(VectorP.from(this.publicKeys).mulBAndSum(
						hRing.mul(yPowers).mulConstant(x.multiply(eK))))
				.add(this.kappa.mul(x.multiply(hRing.sum()).mod(this.n)));

		BigInteger x2 = x.multiply(x).mod(this.n);
		BigInteger x3 = x2.multiply(x).mod(this.n);
		BigInteger d2 = d.multiply(d).mod(this.n);
		BigInteger epsilonExponent = hRing.innerProd(
				ringInverse.mulConstant(d2.negate().mod(this.n)));
		result = result.add(VectorP.from(this.ringAmounts).mulBAndSum(
				hRing.mulConstant(x2.multiply(d).mod(this.n))))
				.add(this.rangeGenerators.mulBAndSum(
						hRange.add(gRange).mulConstant(x3)))
				.add(this.commiter.mulGA(x3.multiply(hRange.innerProd(rangeWeights)).mod(this.n)));

		BigInteger inverseTwo = TWO.modInverse(this.n);
		VectorB vCoefficient = hP.add(hQ).mulConstant(inverseTwo);
		VectorB fCoefficient = hP.sub(hQ).mulConstant(inverseTwo);
		VectorB cInverse = cPowers.inverse();
		result = result.add(this.tagGeneratorsG.mulBAndSum(vCoefficient.mul(cInverse)))
				.add(VectorP.from(this.tags).mulBAndSum(
						vCoefficient.mul(cInverse).mulConstant(x)))
				.add(this.tagGeneratorsH.mulBAndSum(fCoefficient.mulConstant(d)));
		epsilonExponent = epsilonExponent.add(d2.multiply(fCoefficient.sum())).mod(this.n);
		result = result.add(this.epsilon.mul(epsilonExponent));

		BigInteger inverseFour = FOUR.modInverse(this.n);
		BigInteger gammaExponent = lambda.multiply(inverseFour).mod(this.n)
				.multiply(gQ.sum().subtract(gP.sum())).mod(this.n);
		return result.add(this.gamma.mul(gammaExponent));
	}

	private Commitment buildRight(VectorB ringInverse, VectorB cPowers,
			BigInteger eK, BigInteger z, BigInteger d, VectorB eAPowers,
			BigInteger r, BigInteger lambda, BigInteger x) {
		BigInteger r2 = r.multiply(r).mod(this.n);
		BigInteger x2 = x.multiply(x).mod(this.n);
		BigInteger x3 = x2.multiply(x).mod(this.n);
		BigInteger d2 = d.multiply(d).mod(this.n);
		Commitment membershipRoot = rho(this.sK.negate().mod(this.n))
				.add(this.B0.mul(eK)).add(this.kappa.mul(BigInteger.valueOf(this.tagCount)))
				.add(this.F.mul(r)).add(this.Q.mul(r2))
				.add(this.commiter.mulG(eK.multiply(this.w).mod(this.n)));
		Commitment balanceRoot = this.Fbal.mul(r)
				.add(VectorP.from(this.targetAmounts).sum().mul(d))
				.add(this.delta.mul(d.multiply(this.xiBalance).negate().mod(this.n)));
		Commitment rangeRoot = VectorP.from(this.targetAmounts).mulBAndSum(eAPowers)
				.add(this.TA.mul(r)).add(this.QA.mul(r2))
				.add(this.delta.mul(this.sRange.negate().mod(this.n)));

		Commitment tagRight = this.commiter.mulTag(x.multiply(this.w).mod(this.n))
				.add(VectorP.from(this.tags).sum().mul(x.multiply(z).mod(this.n)))
				.add(this.epsilon.mul(d2.multiply(z).multiply(ringInverse.sum()).mod(this.n)))
				.add(this.Y).add(this.tagGeneratorsG.sum().mul(z))
				.add(this.Z.mul(d)).add(this.E.mul(r))
				.add(this.FT.mul(r.multiply(x).mod(this.n)));
		Commitment tagBatched = tagRight.add(this.delta.mul(this.rS.negate().mod(this.n)))
				.add(this.gamma.mul(lambda.multiply(cPowers.sum()).mod(this.n)))
				.add(this.M1.mul(lambda.multiply(r).mod(this.n)))
				.add(this.M2.mul(lambda.multiply(r2).mod(this.n)))
				.add(this.delta.mul(lambda.multiply(this.rHatM).negate().mod(this.n)));
		Commitment publicShift = this.epsilon.mul(
				d2.multiply(z).negate().multiply(ringInverse.sum()).mod(this.n));
		return membershipRoot.mul(x).add(balanceRoot.mul(x2)).add(rangeRoot.mul(x3))
				.add(tagBatched).add(publicShift);
	}

	private VectorP membershipH(BigInteger eK, VectorB yPowers) {
		return repeated(this.kappa, this.ringSize)
				.addP(this.ringGenerators.mulB(BigInteger.ONE.add(eK).mod(this.n)))
				.addP(VectorP.from(this.publicKeys).mulB(yPowers.mulConstant(eK)));
	}

	private VectorP ringCoupling(BigInteger d2, VectorB ringInverse) {
		return repeated(this.epsilon, this.ringSize)
				.mulB(ringInverse.mulConstant(d2.negate().mod(this.n)));
	}

	private VectorP rangeH(VectorB weights) {
		return this.rangeGenerators.addP(
				repeated(this.commiter.mulGA(BigInteger.ONE), weights.size()).mulB(weights));
	}

	private VectorB compress(VectorP g, VectorP h, VectorB witness,
			Commitment input, BigInteger seed) {
		int round = 0;
		while (witness.size() > 8) {
			BigInteger peeled = null;
			if (witness.size() % 2 == 1) {
				/* Peel the first coordinate before the compression challenge. */
				peeled = witness.getList().get(0);
				witness = witness.subVector(1, witness.size());
				g = g.subVector(1, g.size());
				h = h.subVector(1, h.size());
			}
			this.compressionPeel.add(peeled);
			int half = witness.size() / 2;
			VectorB zL = witness.subVector(0, half);
			VectorB zR = witness.subVector(half, witness.size());
			VectorP gL = g.subVector(0, half);
			VectorP gR = g.subVector(half, g.size());
			VectorP hL = h.subVector(0, half);
			VectorP hR = h.subVector(half, h.size());
			Commitment aRound = gR.mulBAndSum(zL.mul(zL).negate());
			Commitment bRound = hR.mulBAndSum(zL)
					.add(gR.mulBAndSum(zL.mul(zR).mulConstant(TWO.negate())));
			Commitment dRound = hL.mulBAndSum(zR)
					.add(gL.mulBAndSum(zL.mul(zR).mulConstant(TWO.negate())));
			Commitment eRound = gL.mulBAndSum(zR.mul(zR).negate());
			this.compressionA.add(aRound);
			this.compressionB.add(bRound);
			this.compressionD.add(dRound);
			this.compressionE.add(eRound);
			BigInteger challenge = compressionChallenge(round, seed, peeled, input,
					aRound, bRound, dRound, eRound);
			BigInteger inverse = challenge.modInverse(this.n);
			witness = zL.add(zR.mulConstant(challenge));
			g = gL.addP(gR.mulB(inverse.multiply(inverse).mod(this.n)));
			h = hL.addP(hR.mulB(inverse));
			input = aRound.mul(inverse.multiply(inverse).mod(this.n))
					.add(bRound.mul(inverse)).add(input).add(dRound.mul(challenge))
					.add(eRound.mul(challenge.multiply(challenge).mod(this.n)));
			round++;
		}
		return witness;
	}

	private BigInteger compressionChallenge(int round, BigInteger seed, BigInteger peeled,
			Commitment input, Commitment aRound, Commitment bRound,
			Commitment dRound, Commitment eRound) {
		List<BigInteger> transcript = new ArrayList<>();
		transcript.add(HashUtils.hash("MosaicCT_sp/v2/compress/" + round).mod(this.n));
		transcript.add(seed.mod(this.n));
		if (peeled != null) {
			transcript.add(peeled.mod(this.n));
		}
		transcript.addAll(input.getCoordList());
		for (Commitment commitment : new Commitment[] {aRound, bRound, dRound, eRound}) {
			transcript.addAll(commitment.getCoordList());
		}
		return nonzero(HashUtils.hash(transcript).mod(this.n));
	}

	public int proofElementCount() {
		return 12 + 4 * this.compressionA.size() + 6
				+ peeledScalarCount() + this.compressedZ.size();
	}

	public int proofSizeBytes() {
		return (12 + 4 * this.compressionA.size()) * 33
				+ (6 + peeledScalarCount() + this.compressedZ.size()) * 32;
	}

	public int transactionElementCount() {
		return proofElementCount() + this.tagCount + 2 * this.targetCount
				+ (this.ringSize + 7) / 8;
	}

	public int responseDimension() {
		return this.ringSize + this.targetCount * this.beta + 2 * this.tagCount;
	}

	public int compressionDimension() {
		return responseDimension();
	}

	public int compressionPaddingSize() {
		return 0;
	}

	private int peeledScalarCount() {
		int count = 0;
		for (BigInteger peeled : this.compressionPeel) {
			if (peeled != null) count++;
		}
		return count;
	}

	private Commitment rho(BigInteger scalar) {
		return this.commiter.mulH(scalar);
	}

	private VectorB rangeWeights(VectorB chiPowers, int bitLength) {
		List<BigInteger> weights = new ArrayList<>();
		for (BigInteger chiPower : chiPowers.getList()) {
			BigInteger twoPower = BigInteger.ONE;
			for (int bit = 0; bit < bitLength; bit++) {
				weights.add(twoPower.multiply(chiPower).mod(this.n));
				twoPower = twoPower.shiftLeft(1).mod(this.n);
			}
		}
		return VectorB.from(weights, this.n);
	}

	private VectorB amountBits(List<BigInteger> values, int bitLength) {
		List<BigInteger> bits = new ArrayList<>();
		for (BigInteger value : values) {
			for (int bit = 0; bit < bitLength; bit++) {
				bits.add(value.testBit(bit) ? BigInteger.ONE : BigInteger.ZERO);
			}
		}
		return VectorB.from(bits, this.n);
	}

	private BigInteger challengeAvoidingPoles(String domain, BigInteger previous,
			VectorB yPowers, Commitment... commitments) {
		BigInteger candidate = challenge(domain, previous, null, commitments);
		while (hasPole(yPowers, candidate)) {
			candidate = candidate.add(BigInteger.ONE).mod(this.n);
			if (candidate.signum() == 0) {
				candidate = BigInteger.ONE;
			}
		}
		return candidate;
	}

	private boolean hasPole(VectorB yPowers, BigInteger candidate) {
		for (BigInteger power : yPowers.getList()) {
			if (power.add(candidate).mod(this.n).signum() == 0) {
				return true;
			}
		}
		return false;
	}

	private BigInteger challenge(String domain, BigInteger previous,
			List<Commitment> prefix, Commitment... commitments) {
		List<BigInteger> transcript = new ArrayList<>();
		transcript.add(HashUtils.hash(domain).mod(this.n));
		transcript.add(previous.mod(this.n));
		if (prefix != null) {
			for (Commitment commitment : prefix) {
				transcript.addAll(commitment.getCoordList());
			}
		}
		for (Commitment commitment : commitments) {
			transcript.addAll(commitment.getCoordList());
		}
		return nonzero(HashUtils.hash(transcript).mod(this.n));
	}

	private BigInteger scalarChallenge(String domain, BigInteger previous,
			BigInteger... scalars) {
		List<BigInteger> transcript = new ArrayList<>();
		transcript.add(HashUtils.hash(domain).mod(this.n));
		transcript.add(previous.mod(this.n));
		for (BigInteger scalar : scalars) {
			transcript.add(scalar.mod(this.n));
		}
		return nonzero(HashUtils.hash(transcript).mod(this.n));
	}

	private BigInteger nonzero(BigInteger value) {
		return value.signum() == 0 ? BigInteger.ONE : value;
	}

	private Commitment auxiliaryBase(String domain) {
		BigInteger order = CommiterConfig.getInstance().getKey().getN();
		BigInteger field = CommiterConfig.getInstance().getKey().getQ();
		ECCurve curve = new ECCurve.Fp(field, BigInteger.ZERO, BigInteger.valueOf(3), order, null);
		return new BouncyCommitment(BouncyKey.mapIntoBN128(HashUtils.hash(domain), curve, field));
	}

	private VectorB selectionVector(int size, List<Integer> indices) {
		List<BigInteger> bits = new ArrayList<>();
		for (int i = 0; i < size; i++) {
			bits.add(BigInteger.ZERO);
		}
		for (int index : indices) {
			bits.set(index, BigInteger.ONE);
		}
		return VectorB.from(bits, this.n);
	}

	private List<Commitment> statement() {
		return concat(this.publicKeys, this.tags, this.ringAmounts, this.targetAmounts);
	}

	private static BigInteger sum(List<BigInteger> values) {
		return values.stream().reduce(BigInteger.ZERO, BigInteger::add);
	}

	private static VectorP repeated(Commitment point, int size) {
		List<Commitment> points = new ArrayList<>();
		for (int i = 0; i < size; i++) {
			points.add(point);
		}
		return VectorP.from(points);
	}

	private VectorP identityPadding(int size) {
		return repeated(this.commiter.getIdentity(), size);
	}

	private static int nextPowerOfTwo(int value) {
		if (value <= 0) {
			throw new IllegalArgumentException("response dimension must be positive");
		}
		int highest = Integer.highestOneBit(value);
		if (highest == value) {
			return value;
		}
		if (highest > (1 << 30)) {
			throw new IllegalArgumentException("response dimension is too large");
		}
		return highest << 1;
	}

	private static <T> List<T> select(List<T> values, List<Integer> indices) {
		List<T> selected = new ArrayList<>();
		for (int index : indices) {
			selected.add(values.get(index));
		}
		return selected;
	}

	@SafeVarargs
	private static List<Commitment> concat(List<Commitment>... lists) {
		List<Commitment> result = new ArrayList<>();
		for (List<Commitment> list : lists) {
			result.addAll(list);
		}
		return result;
	}

	private static void validateInputs(VectorP ringGenerators,
			VectorP tagGeneratorsG, VectorP tagGeneratorsH, VectorP rangeGenerators,
			List<Commitment> publicKeys, List<Commitment> tags,
			List<Commitment> ringAmounts, List<Commitment> targetAmounts,
			List<BigInteger> secretKeys, List<Integer> secretIndices,
			List<BigInteger> targetValues, List<BigInteger> selectedRingBlindings,
			List<BigInteger> targetBlindings, int beta) {
		if (beta <= 0 || ringGenerators.size() != publicKeys.size()
				|| ringAmounts.size() != publicKeys.size()
				|| secretKeys.size() != publicKeys.size()) {
			throw new IllegalArgumentException("invalid ring vectors or beta");
		}
		if (tagGeneratorsG.size() != tags.size() || tagGeneratorsH.size() != tags.size()
				|| secretIndices.size() != tags.size()
				|| selectedRingBlindings.size() != tags.size() || tags.isEmpty()) {
			throw new IllegalArgumentException("invalid tag or selected-input vectors");
		}
		if (targetAmounts.size() != targetValues.size()
				|| targetAmounts.size() != targetBlindings.size() || targetAmounts.isEmpty()
				|| rangeGenerators.size() != targetAmounts.size() * beta) {
			throw new IllegalArgumentException("invalid target or range vectors");
		}
		Set<Integer> unique = new HashSet<>(secretIndices);
		if (unique.size() != secretIndices.size()) {
			throw new IllegalArgumentException("secret indices must be distinct");
		}
		for (int index : secretIndices) {
			if (index < 0 || index >= publicKeys.size()) {
				throw new IllegalArgumentException("secret index out of range: " + index);
			}
		}
	}
}
