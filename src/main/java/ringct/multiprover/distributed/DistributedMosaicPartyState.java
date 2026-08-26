package ringct.multiprover.distributed;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

import org.bouncycastle.math.ec.ECCurve;

import commitment.BouncyCommitment;
import commitment.Commitment;
import commitment.Commiter;
import config.BouncyKey;
import config.CommiterConfig;
import structure.VectorB;
import structure.VectorP;
import utils.HashUtils;

/** One process's witness-local state for the v2 MosaicCT_mp protocol. */
final class DistributedMosaicPartyState {
	private static final BigInteger TWO = BigInteger.valueOf(2);

	private final Commiter commiter = CommiterConfig.getInstance().getCommiter();
	private final BigInteger modulus = CommiterConfig.getInstance().getKey().getN();
	private final MosaicExperimentFixture.PublicData config;
	private final MosaicExperimentFixture.PrivateData witness;
	private final List<Commitment> publicKeys;
	private final List<Commitment> ringAmounts;
	private final List<Commitment> tags;
	private final List<Commitment> targetAmounts;
	private final VectorP ringGenerators;
	private final VectorP tagGeneratorsG;
	private final VectorP tagGeneratorsH;
	private final VectorP rangeGenerators;
	private final Commitment kappa;
	private final Commitment epsilon;
	private final Commitment gamma;
	private final List<Integer> sourcePositions;
	private final List<Integer> targetPositions;
	private final List<Integer> sourceRingIndices = new ArrayList<>();
	private final VectorB sourceSecrets;
	private final VectorB sourceBlindings;
	private final VectorB targetBlindings;
	private final VectorB selection;
	private final VectorB amountBits;
	private final VectorB m;
	private final VectorB mV;
	private final VectorB mF;
	private final VectorB mA;
	private VectorB q;
	private VectorB theta;
	private VectorB alpha;
	private VectorB alphaPrime;
	private VectorB betaVector;
	private final BigInteger rB = this.commiter.rand();
	private final BigInteger rQ = this.commiter.rand();
	private final BigInteger rF = this.commiter.rand();
	private final BigInteger rW = this.commiter.rand();
	private final BigInteger rY = this.commiter.rand();
	private final BigInteger rZ = this.commiter.rand();
	private final BigInteger rM1 = this.commiter.rand();
	private final BigInteger rM2 = this.commiter.rand();
	private final BigInteger rE = this.commiter.rand();
	private final BigInteger rBalance = this.commiter.rand();
	private final BigInteger rRange = this.commiter.rand();
	private final BigInteger rQA = this.commiter.rand();

	DistributedMosaicPartyState(MosaicExperimentFixture.PublicData config,
			MosaicExperimentFixture.PrivateData witness, VectorP ringGenerators,
			VectorP tagGeneratorsG, VectorP tagGeneratorsH, VectorP rangeGenerators,
			List<Commitment> publicKeys, List<Commitment> ringAmounts,
			List<Commitment> tags, List<Commitment> targetAmounts,
			List<Integer> sourcePositions, List<Integer> targetPositions) {
		if (ringGenerators.size() != config.ringSize
				|| tagGeneratorsG.size() != config.sourceCount
				|| tagGeneratorsH.size() != config.sourceCount
				|| rangeGenerators.size() != config.targetCount * config.beta) {
			throw new IllegalArgumentException("MosaicCT_mp public generator dimensions do not match");
		}
		this.config = config;
		this.witness = witness;
		this.ringGenerators = ringGenerators;
		this.tagGeneratorsG = tagGeneratorsG;
		this.tagGeneratorsH = tagGeneratorsH;
		this.rangeGenerators = rangeGenerators;
		this.publicKeys = publicKeys;
		this.ringAmounts = ringAmounts;
		this.tags = tags;
		this.targetAmounts = targetAmounts;
		this.kappa = auxiliaryBase("MosaicCT_sp/v2/kappa");
		this.epsilon = auxiliaryBase("MosaicCT_sp/v2/epsilon");
		this.gamma = auxiliaryBase("MosaicCT_sp/v2/gamma");
		this.sourcePositions = new ArrayList<>(sourcePositions);
		this.targetPositions = new ArrayList<>(targetPositions);
		List<BigInteger> secrets = new ArrayList<>();
		List<BigInteger> sourceOpenings = new ArrayList<>();
		List<BigInteger> selectionValues = zeros(config.ringSize);
		for (MosaicExperimentFixture.Source source : witness.sources) {
			this.sourceRingIndices.add(source.ringIndex);
			secrets.add(source.secretKey);
			sourceOpenings.add(source.amountBlinding);
			selectionValues.set(source.ringIndex, BigInteger.ONE);
		}
		List<BigInteger> targetOpenings = new ArrayList<>();
		List<BigInteger> bits = new ArrayList<>();
		for (MosaicExperimentFixture.Target target : witness.targets) {
			if (target.amount.bitLength() > config.beta) throw new IllegalArgumentException("target is outside range");
			targetOpenings.add(target.amountBlinding);
			for (int bit = 0; bit < config.beta; bit++) {
				bits.add(target.amount.testBit(bit) ? BigInteger.ONE : BigInteger.ZERO);
			}
		}
		this.sourceSecrets = VectorB.from(secrets, this.modulus);
		this.sourceBlindings = VectorB.from(sourceOpenings, this.modulus);
		this.targetBlindings = VectorB.from(targetOpenings, this.modulus);
		this.selection = VectorB.from(selectionValues, this.modulus);
		this.amountBits = VectorB.from(bits, this.modulus);
		this.m = VectorB.randoms(config.ringSize, this.modulus);
		this.mV = VectorB.randoms(witness.sources.size(), this.modulus);
		this.mF = VectorB.randoms(witness.sources.size(), this.modulus);
		this.mA = VectorB.randoms(witness.targets.size() * config.beta, this.modulus);
		this.q = VectorB.zeros(config.ringSize, this.modulus);
		this.theta = VectorB.zeros(config.ringSize, this.modulus);
	}

	List<BigInteger> m() { return this.m.getList(); }
	List<BigInteger> selection() { return this.selection.getList(); }

	void setCrossTermShares(List<BigInteger> qShare, List<BigInteger> thetaOne,
			List<BigInteger> thetaTwo) {
		this.q = VectorB.from(qShare, this.modulus).mulConstant(TWO);
		this.theta = VectorB.from(thetaOne, this.modulus)
				.add(VectorB.from(thetaTwo, this.modulus)).mulConstant(TWO);
	}

	/** Round 1: (B0, Q) with the ring-only quadratic share. */
	PointPair initialMessage() {
		Commitment b0 = rho(this.rB).add(this.ringGenerators.mulBAndSum(this.selection));
		Commitment qPoint = rho(this.rQ)
				.add(this.ringGenerators.mulBAndSum(this.m.mul(this.m).add(this.q).negate()));
		return new PointPair(b0, qPoint);
	}

	/** Round 2 F share: membership masking with eK and the Repair correction. */
	Commitment fMessage(BigInteger y, BigInteger eK) {
		VectorB yPowers = VectorB.powerNWithSeed(this.config.ringSize, y, y, this.modulus);
		VectorB membershipLinear = this.selection.mulConstant(TWO.negate())
				.addConstant(BigInteger.ONE.add(eK));
		return rho(this.rF)
				.add(this.kappa.mul(this.m.sum()))
				.add(this.ringGenerators.mulBAndSum(
						membershipLinear.mul(this.m).sub(this.theta)))
				.add(VectorP.from(this.publicKeys).mulBAndSum(
						yPowers.mul(this.m).mulConstant(eK)))
				.add(this.commiter.mulG(eK.multiply(this.rW).negate().mod(this.modulus)));
	}

	/** Round 2 Y share: selected positional weights on the G tag family. */
	Commitment yMessage(BigInteger y) {
		VectorB powers = VectorB.powerNWithSeed(this.config.ringSize, y, y, this.modulus);
		this.alpha = select(powers, this.sourceRingIndices);
		VectorB mapped = scatter(this.alpha, this.config.sourceCount, this.sourcePositions);
		return this.tagGeneratorsG.mulBAndSum(mapped).add(delta(this.rY));
	}

	/** Round 2 FT share: binds the tags to eta. */
	Commitment fTagMessage() {
		VectorB mapped = scatter(this.mV, this.config.sourceCount, this.sourcePositions);
		return VectorP.from(this.tags).mulBAndSum(mapped)
				.add(this.commiter.mulTag(this.rW.negate().mod(this.modulus)));
	}

	/** Round 3 Z share: reciprocals on the H tag family. */
	Commitment zMessage(BigInteger z) {
		this.alphaPrime = this.alpha.addConstant(z);
		this.betaVector = this.alphaPrime.inverse();
		VectorB mapped = scatter(this.betaVector, this.config.sourceCount, this.sourcePositions);
		return this.tagGeneratorsH.mulBAndSum(mapped).add(delta(this.rZ));
	}

	/** Round 4 (M1, M2) share: party-local tag-indexed products. */
	PointPair mMessage(BigInteger c) {
		VectorB cPowers = VectorB.powerNWithSeed(this.config.sourceCount, c, c, this.modulus);
		VectorB slotPowers = select(cPowers, this.sourcePositions);
		BigInteger m1 = slotPowers.mul(
				this.mF.mul(this.alphaPrime).add(this.mV.mul(this.betaVector))).sum();
		BigInteger m2 = slotPowers.mul(this.mV).mul(this.mF).sum();
		return new PointPair(this.gamma.mul(m1).add(delta(this.rM1)),
				this.gamma.mul(m2).add(delta(this.rM2)));
	}

	/** Round 5a QA share: range mask squares on disjoint target slots. */
	Commitment qaMessage() {
		VectorB rangeMask = scatterRange(this.mA, this.targetPositions);
		return delta(this.rQA)
				.add(this.rangeGenerators.mulBAndSum(rangeMask.mul(rangeMask).negate()));
	}

	/** Round 5b E share: tag consistency on the plain G tag family. */
	Commitment eMessage(BigInteger y, BigInteger z, BigInteger d) {
		BigInteger d2 = d.multiply(d).mod(this.modulus);
		VectorB yPowers = VectorB.powerNWithSeed(this.config.ringSize, y, y, this.modulus);
		VectorB ringInverse = yPowers.addConstant(z).inverse();
		VectorB mappedMV = scatter(this.mV, this.config.sourceCount, this.sourcePositions);
		VectorB mappedMF = scatter(this.mF, this.config.sourceCount, this.sourcePositions);
		BigInteger epsilonMaskShare = this.mF.sum()
				.subtract(this.m.innerProd(ringInverse)).mod(this.modulus);
		return this.tagGeneratorsG.mulBAndSum(mappedMV)
				.add(this.tagGeneratorsH.mulBAndSum(mappedMF.mulConstant(d)))
				.add(delta(this.rE))
				.add(this.epsilon.mul(d2.multiply(epsilonMaskShare).mod(this.modulus)));
	}

	/** Round 5b Fbal share: balance masking on ring amounts. */
	Commitment fbalMessage(BigInteger d) {
		return VectorP.from(this.ringAmounts).mulBAndSum(this.m.mulConstant(d))
				.add(delta(d.multiply(this.rBalance).mod(this.modulus)));
	}

	/** Round 5b TA share: aggregate range masking. */
	Commitment taMessage(BigInteger eA) {
		VectorB eAPowers = VectorB.powerNWithSeed(this.config.targetCount, eA, eA, this.modulus);
		VectorB rangeWeights = rangeWeights(eAPowers);
		VectorB mappedRangeMask = scatterRange(this.mA, this.targetPositions);
		VectorB mappedBits = scatterRange(this.amountBits, this.targetPositions);
		VectorB oneMinusTwoBits = mappedBits.mulConstant(TWO.negate()).addConstant(BigInteger.ONE);
		return delta(this.rRange)
				.add(this.commiter.mulGA(rangeWeights.innerProd(mappedRangeMask)))
				.add(this.rangeGenerators.mulBAndSum(oneMinusTwoBits.mul(mappedRangeMask)));
	}

	/** Final per-party responses: linear ring vector, sparse tag/range vectors,
	 * and the six additive scalars. */
	Response response(BigInteger r, BigInteger eK, BigInteger c, BigInteger d, BigInteger eA) {
		BigInteger r2 = r.multiply(r).mod(this.modulus);
		VectorB cPowers = VectorB.powerNWithSeed(this.config.sourceCount, c, c, this.modulus);
		VectorB eAPowers = VectorB.powerNWithSeed(this.config.targetCount, eA, eA, this.modulus);
		VectorB slotPowers = select(cPowers, this.sourcePositions);
		VectorB zetaR = this.selection.add(this.m.mulConstant(r));
		VectorB localTagV = slotPowers.mul(this.alphaPrime.add(this.mV.mulConstant(r)));
		VectorB localTagF = this.betaVector.add(this.mF.mulConstant(r));
		VectorB localRange = this.amountBits.add(this.mA.mulConstant(r));
		VectorB sparseTagV = scatter(localTagV, this.config.sourceCount, this.sourcePositions);
		VectorB sparseTagF = scatter(localTagF, this.config.sourceCount, this.sourcePositions);
		VectorB sparseRange = scatterRange(localRange, this.targetPositions);
		BigInteger w = this.alpha.innerProd(this.sourceSecrets)
				.add(this.rW.multiply(r)).mod(this.modulus);
		BigInteger sK = eK.multiply(this.rB).add(r.multiply(this.rF))
				.add(r2.multiply(this.rQ)).mod(this.modulus);
		BigInteger xiBalance = this.targetBlindings.sum().subtract(this.sourceBlindings.sum())
				.add(r.multiply(this.rBalance)).mod(this.modulus);
		BigInteger sRange = weightedBlindings(eAPowers).add(r.multiply(this.rRange))
				.add(r2.multiply(this.rQA)).mod(this.modulus);
		BigInteger rHatM = r.multiply(this.rM1).add(r2.multiply(this.rM2)).mod(this.modulus);
		BigInteger rS = this.rY.add(r.multiply(this.rE)).add(d.multiply(this.rZ)).mod(this.modulus);
		return new Response(zetaR, sparseTagV, sparseTagF, sparseRange, w, sK,
				xiBalance, sRange, rHatM, rS);
	}

	private BigInteger weightedBlindings(VectorB eAPowers) {
		BigInteger result = BigInteger.ZERO;
		for (int i = 0; i < this.targetPositions.size(); i++) {
			result = result.add(eAPowers.getList().get(this.targetPositions.get(i))
					.multiply(this.targetBlindings.getList().get(i))).mod(this.modulus);
		}
		return result;
	}

	private VectorB scatterRange(VectorB local, List<Integer> positions) {
		List<BigInteger> result = zeros(this.config.targetCount * this.config.beta);
		for (int target = 0; target < positions.size(); target++) {
			for (int bit = 0; bit < this.config.beta; bit++) {
				result.set(positions.get(target) * this.config.beta + bit,
						local.getList().get(target * this.config.beta + bit));
			}
		}
		return VectorB.from(result, this.modulus);
	}

	private VectorB scatter(VectorB local, int size, List<Integer> positions) {
		List<BigInteger> result = zeros(size);
		for (int i = 0; i < positions.size(); i++) result.set(positions.get(i), local.getList().get(i));
		return VectorB.from(result, this.modulus);
	}

	private VectorB rangeWeights(VectorB chiPowers) {
		List<BigInteger> result = new ArrayList<>();
		for (BigInteger power : chiPowers.getList()) {
			BigInteger two = BigInteger.ONE;
			for (int bit = 0; bit < this.config.beta; bit++) {
				result.add(power.multiply(two).mod(this.modulus));
				two = two.shiftLeft(1).mod(this.modulus);
			}
		}
		return VectorB.from(result, this.modulus);
	}

	private VectorB select(VectorB values, List<Integer> indices) {
		List<BigInteger> result = new ArrayList<>();
		for (int index : indices) result.add(values.getList().get(index));
		return VectorB.from(result, this.modulus);
	}

	private Commitment auxiliaryBase(String domain) {
		BigInteger order = CommiterConfig.getInstance().getKey().getN();
		BigInteger field = CommiterConfig.getInstance().getKey().getQ();
		ECCurve curve = new ECCurve.Fp(field, BigInteger.ZERO, BigInteger.valueOf(3), order, null);
		return new BouncyCommitment(BouncyKey.mapIntoBN128(HashUtils.hash(domain), curve, field));
	}

	private Commitment rho(BigInteger value) { return this.commiter.mulH(value); }
	private Commitment delta(BigInteger value) { return this.commiter.mulHA(value); }

	private static List<BigInteger> zeros(int size) {
		List<BigInteger> result = new ArrayList<>();
		for (int i = 0; i < size; i++) result.add(BigInteger.ZERO);
		return result;
	}

	static final class PointPair {
		final Commitment first;
		final Commitment second;
		PointPair(Commitment first, Commitment second) { this.first = first; this.second = second; }
	}

	static final class PointTriple {
		final Commitment first;
		final Commitment second;
		final Commitment third;
		PointTriple(Commitment first, Commitment second, Commitment third) {
			this.first = first;
			this.second = second;
			this.third = third;
		}
	}

	static final class Response {
		final VectorB zetaR;
		final VectorB sparseTagV;
		final VectorB sparseTagF;
		final VectorB sparseRange;
		final BigInteger w;
		final BigInteger sK;
		final BigInteger xiBalance;
		final BigInteger sRange;
		final BigInteger rHatM;
		final BigInteger rS;
		Response(VectorB zetaR, VectorB sparseTagV, VectorB sparseTagF,
				VectorB sparseRange, BigInteger w, BigInteger sK, BigInteger xiBalance,
				BigInteger sRange, BigInteger rHatM, BigInteger rS) {
			this.zetaR = zetaR;
			this.sparseTagV = sparseTagV;
			this.sparseTagF = sparseTagF;
			this.sparseRange = sparseRange;
			this.w = w;
			this.sK = sK;
			this.xiBalance = xiBalance;
			this.sRange = sRange;
			this.rHatM = rHatM;
			this.rS = rS;
		}
	}
}
