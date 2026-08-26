package ringct.multiprover;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.math.ec.ECCurve;

import commitment.BouncyCommitment;
import commitment.Commitment;
import config.BouncyKey;
import config.CommiterConfig;
import structure.VectorB;
import structure.VectorP;
import utils.HashUtils;
import zkp.PedersenZKP;
import ringct.multiprover.network.NoOpProtocolNetwork;
import ringct.multiprover.network.ProtocolNetwork;
import ringct.multiprover.network.ProtocolWire;

/**
 * Collaborative prover for the security-proof-aligned MosaicCT_sp redesign
 * ("v2"). The aggregate is exactly a {@code ringct.MosaicCT_sp} transcript on
 * the merged witness: identical challenge domains, statement binding,
 * transcript order, response dimension, and verification equation.
 *
 * <p>Transcript mirrors MosaicCT_sp:
 * (B0,Q) -> (y,eK) -> (F,Y) -> z -> Z -> c -> (M1,M2) -> d -> QA -> eA
 * -> (E,Fbal,TA) -> r -> lambda -> x -> compression rounds.
 *
 * <p>Distribution plan: witness-local terms are computed by their owning
 * payer, linear messages are aggregated by the combiner, Repair (BatchMtA)
 * recovers the cross-party products of m^2 and b*m, PAVU places tag- and
 * target-indexed values at hidden global slots, and PAVU.Merge reconstructs
 * the tagV/tagF/range responses. No other term needs secure computation.
 */
public final class MosaicCT_mp extends PedersenZKP {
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

	private final Commitment B0;
	private final Commitment Q;
	private final Commitment F;
	private final Commitment Y;
	private final Commitment FT;
	private final Commitment Z;
	private final Commitment M1;
	private final Commitment M2;
	private final Commitment QA;
	private final Commitment E;
	private final Commitment Fbal;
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
	private final MosaicExecutionReport executionReport;

	public MosaicCT_mp(MosaicProtocolConfig protocolConfig, VectorP ringGenerators,
			VectorP tagGeneratorsG, VectorP tagGeneratorsH, VectorP rangeGenerators,
			List<Commitment> publicKeys, List<Commitment> ringAmounts,
			List<MosaicParticipant> participants,
			PositionAwareVectorUnion pavu, BatchMtA batchMtA) {
		this(protocolConfig, ringGenerators, tagGeneratorsG, tagGeneratorsH,
				rangeGenerators, publicKeys, ringAmounts, participants, pavu,
				batchMtA, NoOpProtocolNetwork.INSTANCE);
	}

	public MosaicCT_mp(MosaicProtocolConfig protocolConfig, VectorP ringGenerators,
			VectorP tagGeneratorsG, VectorP tagGeneratorsH, VectorP rangeGenerators,
			List<Commitment> publicKeys, List<Commitment> ringAmounts,
			List<MosaicParticipant> participants,
			PositionAwareVectorUnion pavu, BatchMtA batchMtA, ProtocolNetwork network) {
		validatePublicInputs(protocolConfig, ringGenerators, tagGeneratorsG,
				tagGeneratorsH, rangeGenerators, publicKeys, ringAmounts,
				participants, pavu, batchMtA);
		if (network == null) throw new IllegalArgumentException("MosaicCT_mp protocol network is required");
		this.ringGenerators = ringGenerators;
		this.tagGeneratorsG = tagGeneratorsG;
		this.tagGeneratorsH = tagGeneratorsH;
		this.rangeGenerators = rangeGenerators;
		this.publicKeys = Collections.unmodifiableList(new ArrayList<>(publicKeys));
		this.ringAmounts = Collections.unmodifiableList(new ArrayList<>(ringAmounts));
		this.ringSize = publicKeys.size();
		this.tagCount = protocolConfig.sourceCount();
		this.targetCount = protocolConfig.targetCount();
		this.beta = protocolConfig.beta();

		/* Identical auxiliary bases to MosaicCT_sp: deterministic domain hash. */
		this.kappa = auxiliaryBase("MosaicCT_sp/v2/kappa");
		this.epsilon = auxiliaryBase("MosaicCT_sp/v2/epsilon");
		this.gamma = auxiliaryBase("MosaicCT_sp/v2/gamma");

		List<String> participantOrder = new ArrayList<>();
		Map<String, List<Commitment>> localTags = new HashMap<>();
		Map<String, List<Commitment>> localTargets = new HashMap<>();
		for (MosaicParticipant participant : participants) {
			participantOrder.add(participant.id());
			List<Commitment> partyTags = new ArrayList<>();
			for (MosaicParticipant.Source source : participant.sources()) {
				partyTags.add(this.commiter.mulTag(source.secretKey()));
			}
			localTags.put(participant.id(), partyTags);
			List<Commitment> partyTargets = new ArrayList<>();
			for (MosaicParticipant.Target target : participant.targets()) {
				partyTargets.add(this.commiter.commitToA(target.amount(), target.amountBlinding()));
			}
			localTargets.put(participant.id(), partyTargets);
		}
		PositionAwareVectorUnion.Layout<Commitment> tagLayout = pavu.align(participantOrder,
				localTags, this.tagCount, protocolConfig.sourceCapacityPerParticipant());
		PositionAwareVectorUnion.Layout<Commitment> targetLayout = pavu.align(participantOrder,
				localTargets, this.targetCount, protocolConfig.targetCapacityPerParticipant());
		this.tags = Collections.unmodifiableList(new ArrayList<>(tagLayout.orderedRecords()));
		this.targetAmounts = Collections.unmodifiableList(new ArrayList<>(targetLayout.orderedRecords()));

		List<ParticipantState> states = new ArrayList<>();
		for (MosaicParticipant participant : participants) {
			states.add(new ParticipantState(participant, tagLayout.positionsFor(participant.id()),
					targetLayout.positionsFor(participant.id())));
		}

		int pairCount = 0;
		for (int a = 0; a < states.size(); a++) {
			for (int b = a + 1; b < states.size(); b++) {
				applyCrossTerms(states.get(a), states.get(b), batchMtA);
				pairCount++;
			}
		}

		List<Commitment> statement = statement();
		BigInteger context = HashUtils.hash(BigInteger.valueOf(this.ringSize),
				BigInteger.valueOf(this.tagCount), BigInteger.valueOf(this.targetCount),
				BigInteger.valueOf(this.beta)).mod(this.n);

		/* Round 1: (B0, Q). Q is ring-only; tag and range masks appear later. */
		List<Commitment> localB0 = new ArrayList<>();
		List<Commitment> localQ = new ArrayList<>();
		for (ParticipantState state : states) {
			Commitment b0Share = rho(state.rB).add(this.ringGenerators.mulBAndSum(state.selection));
			Commitment qShare = rho(state.rQ)
					.add(this.ringGenerators.mulBAndSum(
							state.m.mul(state.m).add(state.q).negate()));
			localB0.add(b0Share);
			localQ.add(qShare);
			network.send(state.id, "COMBINER", ProtocolWire.points(b0Share, qShare));
		}
		this.B0 = sumPoints(localB0);
		this.Q = sumPoints(localQ);
		broadcast(network, states, ProtocolWire.points(this.B0, this.Q));

		BigInteger y = challenge("MosaicCT_sp/v2/y", context, statement, this.B0, this.Q);
		BigInteger eK = challenge("MosaicCT_sp/v2/eK", y, null);
		VectorB yPowers = VectorB.powerNWithSeed(this.ringSize, y, y, this.n);

		/* Round 2: (F, Y). */
		List<Commitment> localF = new ArrayList<>();
		List<Commitment> localY = new ArrayList<>();
		List<Commitment> localFT = new ArrayList<>();
		for (ParticipantState state : states) {
			state.alpha = selectVector(yPowers, state.sourceRingIndices);
			VectorB membershipLinear = state.selection.mulConstant(TWO.negate())
					.addConstant(BigInteger.ONE.add(eK));
			Commitment fShare = rho(state.rF)
					.add(this.kappa.mul(state.m.sum()))
					.add(this.ringGenerators.mulBAndSum(
							membershipLinear.mul(state.m).sub(state.theta)))
					.add(VectorP.from(this.publicKeys).mulBAndSum(
							yPowers.mul(state.m).mulConstant(eK)))
					.add(this.commiter.mulG(eK.multiply(state.rW).negate().mod(this.n)));
			VectorB mappedAlpha = scatter(state.alpha, this.tagCount, state.sourcePositions);
			Commitment yShare = this.tagGeneratorsG.mulBAndSum(mappedAlpha)
					.add(delta(state.rY));
			/* FT share binds tags to eta: prod T_u^{mV_u} . eta^{-rw} */
			VectorB mappedMV = scatter(state.mV, this.tagCount, state.sourcePositions);
			Commitment ftShare = VectorP.from(this.tags).mulBAndSum(mappedMV)
					.add(this.commiter.mulTag(state.rW.negate().mod(this.n)));
			localF.add(fShare);
			localY.add(yShare);
			localFT.add(ftShare);
			network.send(state.id, "COMBINER", ProtocolWire.points(fShare, yShare, ftShare));
		}
		this.F = sumPoints(localF);
		this.Y = sumPoints(localY);
		this.FT = sumPoints(localFT);
		broadcast(network, states, ProtocolWire.points(this.F, this.Y, this.FT));

		BigInteger z = challengeAvoidingPoles("MosaicCT_sp/v2/z", eK, yPowers,
				this.F, this.Y, this.FT);
		VectorB ringInverse = yPowers.addConstant(z).inverse();

		/* Round 3: Z. */
		List<Commitment> localZ = new ArrayList<>();
		for (ParticipantState state : states) {
			state.alphaPrime = state.alpha.addConstant(z);
			state.betaVector = state.alphaPrime.inverse();
			VectorB mappedBeta = scatter(state.betaVector, this.tagCount, state.sourcePositions);
			Commitment zShare = this.tagGeneratorsH.mulBAndSum(mappedBeta)
					.add(delta(state.rZ));
			localZ.add(zShare);
			network.send(state.id, "COMBINER", ProtocolWire.points(zShare));
		}
		this.Z = sumPoints(localZ);
		broadcast(network, states, ProtocolWire.points(this.Z));

		BigInteger c = challenge("MosaicCT_sp/v2/c", z, null, this.Z);
		VectorB cPowers = VectorB.powerNWithSeed(this.tagCount, c, c, this.n);

		/* Round 4: (M1, M2). Tag-indexed products are party-local. */
		List<Commitment> localM1 = new ArrayList<>();
		List<Commitment> localM2 = new ArrayList<>();
		for (ParticipantState state : states) {
			VectorB slotPowers = selectVector(cPowers, state.sourcePositions);
			BigInteger m1 = slotPowers.mul(
					state.mF.mul(state.alphaPrime).add(state.mV.mul(state.betaVector))).sum();
			BigInteger m2 = slotPowers.mul(state.mV).mul(state.mF).sum();
			localM1.add(this.gamma.mul(m1).add(delta(state.rM1)));
			localM2.add(this.gamma.mul(m2).add(delta(state.rM2)));
			network.send(state.id, "COMBINER", ProtocolWire.points(localM1.get(localM1.size() - 1),
					localM2.get(localM2.size() - 1)));
		}
		this.M1 = sumPoints(localM1);
		this.M2 = sumPoints(localM2);
		broadcast(network, states, ProtocolWire.points(this.M1, this.M2));

		BigInteger d = challenge("MosaicCT_sp/v2/d", c, null, this.M1, this.M2);
		BigInteger d2 = d.multiply(d).mod(this.n);

		/* Round 5a: QA, then eA. */
		List<Commitment> localQA = new ArrayList<>();
		for (ParticipantState state : states) {
			VectorB rangeMask = scatterRange(state.mA, state.targetPositions);
			localQA.add(delta(state.rQA)
					.add(this.rangeGenerators.mulBAndSum(rangeMask.mul(rangeMask).negate())));
			network.send(state.id, "COMBINER", ProtocolWire.points(localQA.get(localQA.size() - 1)));
		}
		this.QA = sumPoints(localQA);
		broadcast(network, states, ProtocolWire.points(this.QA));

		BigInteger eA = challenge("MosaicCT_sp/v3/eA", d, null, this.QA);
		VectorB eAPowers = VectorB.powerNWithSeed(this.targetCount, eA, eA, this.n);
		VectorB rangeWeights = rangeWeights(eAPowers, this.beta);

		/* Round 5b: (E, Fbal, TA). */
		List<Commitment> localE = new ArrayList<>();
		List<Commitment> localFbal = new ArrayList<>();
		List<Commitment> localTA = new ArrayList<>();
		for (ParticipantState state : states) {
			VectorB mappedMV = scatter(state.mV, this.tagCount, state.sourcePositions);
			VectorB mappedMF = scatter(state.mF, this.tagCount, state.sourcePositions);
			VectorB mappedRangeMask = scatterRange(state.mA, state.targetPositions);
			VectorB mappedBits = scatterRange(state.amountBits, state.targetPositions);
			BigInteger epsilonMaskShare = state.mF.sum()
					.subtract(state.m.innerProd(ringInverse)).mod(this.n);
			Commitment eShare = this.tagGeneratorsG.mulBAndSum(mappedMV)
					.add(this.tagGeneratorsH.mulBAndSum(mappedMF.mulConstant(d)))
					.add(delta(state.rE))
					.add(this.epsilon.mul(d2.multiply(epsilonMaskShare).mod(this.n)));
			Commitment fbalShare = VectorP.from(this.ringAmounts)
					.mulBAndSum(state.m.mulConstant(d))
					.add(delta(d.multiply(state.rBalance).mod(this.n)));
			VectorB oneMinusTwoBits = mappedBits.mulConstant(TWO.negate())
					.addConstant(BigInteger.ONE);
			Commitment taShare = delta(state.rRange)
					.add(this.commiter.mulGA(rangeWeights.innerProd(mappedRangeMask)))
					.add(this.rangeGenerators.mulBAndSum(oneMinusTwoBits.mul(mappedRangeMask)));
			localE.add(eShare);
			localFbal.add(fbalShare);
			localTA.add(taShare);
			network.send(state.id, "COMBINER", ProtocolWire.points(eShare, fbalShare, taShare));
		}
		this.E = sumPoints(localE);
		this.Fbal = sumPoints(localFbal);
		this.TA = sumPoints(localTA);
		broadcast(network, states, ProtocolWire.points(this.E, this.Fbal, this.TA));

		BigInteger r = challenge("MosaicCT_sp/v3/r", eA, null, this.E, this.Fbal, this.TA);
		BigInteger r2 = r.multiply(r).mod(this.n);

		/* Responses: linear ring response in the clear; tag and range
		 * responses through PAVU secret-share merge; scalars aggregated. */
		VectorB zetaRing = VectorB.zeros(this.ringSize, this.n);
		VectorB zetaRange = VectorB.zeros(this.targetCount * this.beta, this.n);
		VectorB zetaTagV = VectorB.zeros(this.tagCount, this.n);
		VectorB zetaTagF = VectorB.zeros(this.tagCount, this.n);
		BigInteger aggregateW = BigInteger.ZERO;
		BigInteger aggregateSK = BigInteger.ZERO;
		BigInteger aggregateXiBalance = BigInteger.ZERO;
		BigInteger aggregateSRange = BigInteger.ZERO;
		BigInteger aggregateRHatM = BigInteger.ZERO;
		BigInteger aggregateRS = BigInteger.ZERO;
		List<VectorB> localTagVResponses = new ArrayList<>();
		List<VectorB> localTagFResponses = new ArrayList<>();
		List<VectorB> localRangeResponses = new ArrayList<>();
		for (ParticipantState state : states) {
			zetaRing = zetaRing.add(state.selection.add(state.m.mulConstant(r)));
			VectorB slotPowers = selectVector(cPowers, state.sourcePositions);
			VectorB localTagV = slotPowers.mul(state.alphaPrime.add(state.mV.mulConstant(r)));
			VectorB localTagF = state.betaVector.add(state.mF.mulConstant(r));
			VectorB localZetaRange = state.amountBits.add(state.mA.mulConstant(r));
			localTagVResponses.add(scatter(localTagV, this.tagCount, state.sourcePositions));
			localTagFResponses.add(scatter(localTagF, this.tagCount, state.sourcePositions));
			localRangeResponses.add(scatterRange(localZetaRange, state.targetPositions));

			BigInteger localW = state.alpha.innerProd(state.sourceSecrets)
					.add(state.rW.multiply(r)).mod(this.n);
			BigInteger localSK = eK.multiply(state.rB).add(r.multiply(state.rF))
					.add(r2.multiply(state.rQ)).mod(this.n);
			BigInteger localXiBalance = state.targetBlindings.sum()
					.subtract(state.sourceBlindings.sum())
					.add(r.multiply(state.rBalance)).mod(this.n);
			BigInteger localSRange = localWeightedBlindings(state, eAPowers)
					.add(r.multiply(state.rRange)).add(r2.multiply(state.rQA)).mod(this.n);
			BigInteger localRHatM = r.multiply(state.rM1).add(r2.multiply(state.rM2)).mod(this.n);
			BigInteger localRS = state.rY.add(r.multiply(state.rE))
					.add(d.multiply(state.rZ)).mod(this.n);
			aggregateW = aggregateW.add(localW).mod(this.n);
			aggregateSK = aggregateSK.add(localSK).mod(this.n);
			aggregateXiBalance = aggregateXiBalance.add(localXiBalance).mod(this.n);
			aggregateSRange = aggregateSRange.add(localSRange).mod(this.n);
			aggregateRHatM = aggregateRHatM.add(localRHatM).mod(this.n);
			aggregateRS = aggregateRS.add(localRS).mod(this.n);
			List<BigInteger> combinerResponse = new ArrayList<>();
			for (BigInteger value : state.selection.add(state.m.mulConstant(r)).getList()) {
				combinerResponse.add(value);
			}
			combinerResponse.add(localW);
			combinerResponse.add(localSK);
			combinerResponse.add(localXiBalance);
			combinerResponse.add(localSRange);
			combinerResponse.add(localRHatM);
			combinerResponse.add(localRS);
			network.send(state.id, "COMBINER", ProtocolWire.scalars(combinerResponse));
		}
		zetaRange = sumVectors(localRangeResponses);
		zetaTagV = sumVectors(localTagVResponses);
		zetaTagF = sumVectors(localTagFResponses);
		VectorB mergedTagV = secretShareMerge(states, localTagVResponses, this.tagCount, network);
		VectorB mergedTagF = secretShareMerge(states, localTagFResponses, this.tagCount, network);
		VectorB mergedRange = secretShareMerge(states, localRangeResponses,
				this.targetCount * this.beta, network);
		if (!mergedTagV.getList().equals(zetaTagV.getList())
				|| !mergedTagF.getList().equals(zetaTagF.getList())
				|| !mergedRange.getList().equals(zetaRange.getList())) {
			throw new IllegalStateException("network PAVU scalar merge did not reconstruct responses");
		}
		this.w = aggregateW;
		this.sK = aggregateSK;
		this.xiBalance = aggregateXiBalance;
		this.sRange = aggregateSRange;
		this.rHatM = aggregateRHatM;
		this.rS = aggregateRS;

		BigInteger lambda = scalarChallenge("MosaicCT_sp/v2/lambda", r,
				this.w, this.sK, this.xiBalance, this.sRange, this.rHatM, this.rS);
		BigInteger x = scalarChallenge("MosaicCT_sp/v2/x", lambda,
				this.w, this.sK, this.xiBalance, this.sRange, this.rHatM, this.rS);

		VectorB tagP = mergedTagV.add(mergedTagF);
		VectorB tagQ = mergedTagV.sub(mergedTagF);
		VectorB compressionWitness = zetaRing.append(zetaRange).append(tagP).append(tagQ);
		Commitment compressionInput = buildRight(ringInverse, cPowers, eK, z, d,
				eAPowers, r, lambda, x);
		this.compressedZ = compress(compressionG(x, lambda), compressionH(eK, yPowers,
				ringInverse, cPowers, rangeWeights, d, lambda, x), compressionWitness,
				compressionInput, x);
		byte[] finalProof = toByteArray();
		broadcast(network, states, finalProof);
		this.executionReport = new MosaicExecutionReport(states.size(), pairCount,
				pairCount * 3 * this.ringSize, tagLayout.fixedInputSlots(), targetLayout.fixedInputSlots(),
				batchMtA.securityModel(), pavu.securityModel());
	}

	/**
	 * Builds the public compressed proof from messages already aggregated by a
	 * distributed Combiner. No participant witness is accepted by this factory.
	 */
	public static MosaicCT_mp fromAggregatedTranscript(VectorP ringGenerators,
			VectorP tagGeneratorsG, VectorP tagGeneratorsH, VectorP rangeGenerators,
			List<Commitment> publicKeys, List<Commitment> tags,
			List<Commitment> ringAmounts, List<Commitment> targetAmounts, int beta,
			Commitment B0, Commitment Q, Commitment F, Commitment Y, Commitment FT,
			Commitment Z, Commitment M1, Commitment M2, Commitment QA, Commitment E,
			Commitment Fbal, Commitment TA, VectorB zetaRing, VectorB zetaRange,
			VectorB tagP, VectorB tagQ, BigInteger w, BigInteger sK,
			BigInteger xiBalance, BigInteger sRange, BigInteger rHatM,
			BigInteger rS, int participantCount, int pairCount) {
		return new MosaicCT_mp(ringGenerators, tagGeneratorsG, tagGeneratorsH,
				rangeGenerators, publicKeys, tags, ringAmounts, targetAmounts, beta,
				B0, Q, F, Y, FT, Z, M1, M2, QA, E, Fbal, TA, zetaRing, zetaRange,
				tagP, tagQ, w, sK, xiBalance, sRange, rHatM, rS,
				participantCount, pairCount);
	}

	private MosaicCT_mp(VectorP ringGenerators, VectorP tagGeneratorsG,
			VectorP tagGeneratorsH, VectorP rangeGenerators,
			List<Commitment> publicKeys, List<Commitment> tags,
			List<Commitment> ringAmounts, List<Commitment> targetAmounts, int beta,
			Commitment B0, Commitment Q, Commitment F, Commitment Y, Commitment FT,
			Commitment Z, Commitment M1, Commitment M2, Commitment QA, Commitment E,
			Commitment Fbal, Commitment TA, VectorB zetaRing, VectorB zetaRange,
			VectorB tagP, VectorB tagQ, BigInteger w, BigInteger sK,
			BigInteger xiBalance, BigInteger sRange, BigInteger rHatM,
			BigInteger rS, int participantCount, int pairCount) {
		if (ringGenerators == null || tagGeneratorsG == null || tagGeneratorsH == null
				|| rangeGenerators == null || publicKeys == null || tags == null
				|| ringAmounts == null || targetAmounts == null || beta <= 0
				|| B0 == null || Q == null || F == null || Y == null || FT == null
				|| Z == null || M1 == null || M2 == null || QA == null || E == null
				|| Fbal == null || TA == null || zetaRing == null || zetaRange == null
				|| tagP == null || tagQ == null || w == null || sK == null
				|| xiBalance == null || sRange == null || rHatM == null || rS == null
				|| participantCount < 2 || pairCount < 1) {
			throw new IllegalArgumentException("invalid aggregated MosaicCT_mp transcript");
		}
		this.ringGenerators = ringGenerators;
		this.tagGeneratorsG = tagGeneratorsG;
		this.tagGeneratorsH = tagGeneratorsH;
		this.rangeGenerators = rangeGenerators;
		this.publicKeys = Collections.unmodifiableList(new ArrayList<>(publicKeys));
		this.tags = Collections.unmodifiableList(new ArrayList<>(tags));
		this.ringAmounts = Collections.unmodifiableList(new ArrayList<>(ringAmounts));
		this.targetAmounts = Collections.unmodifiableList(new ArrayList<>(targetAmounts));
		this.ringSize = publicKeys.size();
		this.tagCount = tags.size();
		this.targetCount = targetAmounts.size();
		this.beta = beta;
		this.kappa = auxiliaryBase("MosaicCT_sp/v2/kappa");
		this.epsilon = auxiliaryBase("MosaicCT_sp/v2/epsilon");
		this.gamma = auxiliaryBase("MosaicCT_sp/v2/gamma");
		if (ringGenerators.size() != this.ringSize || ringAmounts.size() != this.ringSize
				|| tagGeneratorsG.size() != this.tagCount
				|| tagGeneratorsH.size() != this.tagCount
				|| rangeGenerators.size() != this.targetCount * beta
				|| zetaRing.size() != this.ringSize
				|| zetaRange.size() != this.targetCount * beta
				|| tagP.size() != this.tagCount || tagQ.size() != this.tagCount) {
			throw new IllegalArgumentException("aggregated MosaicCT_mp dimensions do not match");
		}
		this.B0 = B0;
		this.Q = Q;
		this.F = F;
		this.Y = Y;
		this.FT = FT;
		this.Z = Z;
		this.M1 = M1;
		this.M2 = M2;
		this.QA = QA;
		this.E = E;
		this.Fbal = Fbal;
		this.TA = TA;
		this.w = w.mod(this.n);
		this.sK = sK.mod(this.n);
		this.xiBalance = xiBalance.mod(this.n);
		this.sRange = sRange.mod(this.n);
		this.rHatM = rHatM.mod(this.n);
		this.rS = rS.mod(this.n);

		BigInteger[] challenges = deriveChallenges();
		BigInteger eK = challenges[0];
		BigInteger z = challenges[1];
		BigInteger d = challenges[2];
		BigInteger eA = challenges[3];
		BigInteger r = challenges[4];
		BigInteger lambda = challenges[5];
		BigInteger x = challenges[6];
		VectorB yPowers = VectorB.powerNWithSeed(this.ringSize, challenges[7], challenges[7], this.n);
		VectorB ringInverse = yPowers.addConstant(z).inverse();
		VectorB cPowers = VectorB.powerNWithSeed(this.tagCount, challenges[8], challenges[8], this.n);
		VectorB eAPowers = VectorB.powerNWithSeed(this.targetCount, eA, eA, this.n);
		VectorB rangeWeights = rangeWeights(eAPowers, this.beta);

		VectorB compressionWitness = zetaRing.append(zetaRange).append(tagP).append(tagQ);
		Commitment compressionInput = buildRight(ringInverse, cPowers, eK, z, d,
				eAPowers, r, lambda, x);
		this.compressedZ = compress(compressionG(x, lambda), compressionH(eK, yPowers,
				ringInverse, cPowers, rangeWeights, d, lambda, x), compressionWitness,
				compressionInput, x);
		this.executionReport = new MosaicExecutionReport(participantCount, pairCount,
				pairCount * 3 * this.ringSize, 0, 0,
				"DISTRIBUTED_PAILLIER", "DISTRIBUTED_PAVU");
	}

	@Override
	public boolean verify() {
		BigInteger[] challenges = deriveChallenges();
		BigInteger eK = challenges[0];
		BigInteger z = challenges[1];
		BigInteger d = challenges[2];
		BigInteger eA = challenges[3];
		BigInteger r = challenges[4];
		BigInteger lambda = challenges[5];
		BigInteger x = challenges[6];
		VectorB yPowers = VectorB.powerNWithSeed(this.ringSize, challenges[7], challenges[7], this.n);
		VectorB ringInverse = yPowers.addConstant(z).inverse();
		VectorB cPowers = VectorB.powerNWithSeed(this.tagCount, challenges[8], challenges[8], this.n);
		VectorB eAPowers = VectorB.powerNWithSeed(this.targetCount, eA, eA, this.n);
		VectorB rangeWeights = rangeWeights(eAPowers, this.beta);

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

	public MosaicExecutionReport executionReport() { return this.executionReport; }
	public int proofElementCount() {
		return 12 + 4 * this.compressionA.size() + 6
				+ peeledScalarCount() + this.compressedZ.size();
	}
	public int proofSizeBytes() {
		return (12 + 4 * this.compressionA.size()) * 33
				+ (6 + peeledScalarCount() + this.compressedZ.size()) * 32;
	}
	public int responseDimension() {
		return this.ringSize + this.targetCount * this.beta + 2 * this.tagCount;
	}
	public int compressionDimension() { return responseDimension(); }
	public int compressionPaddingSize() { return 0; }

	private int peeledScalarCount() {
		int count = 0;
		for (BigInteger peeled : this.compressionPeel) {
			if (peeled != null) count++;
		}
		return count;
	}

	/**
	 * Compact public-proof encoding: compressed BN128 points followed by fixed
	 * 32-byte field scalars. This intentionally replaces the inherited Java object
	 * serialization, which cannot serialize Bouncy Castle 1.56 ECPoint objects.
	 */
	@Override
	public byte[] toByteArray() {
		ByteArrayOutputStream output = new ByteArrayOutputStream(proofSizeBytes());
		writePoint(output, this.B0);
		writePoint(output, this.Q);
		writePoint(output, this.F);
		writePoint(output, this.Y);
		writePoint(output, this.FT);
		writePoint(output, this.Z);
		writePoint(output, this.M1);
		writePoint(output, this.M2);
		writePoint(output, this.QA);
		writePoint(output, this.E);
		writePoint(output, this.Fbal);
		writePoint(output, this.TA);
		for (int round = 0; round < this.compressionA.size(); round++) {
			writePoint(output, this.compressionA.get(round));
			writePoint(output, this.compressionB.get(round));
			writePoint(output, this.compressionD.get(round));
			writePoint(output, this.compressionE.get(round));
		}
		writeScalar(output, this.w);
		writeScalar(output, this.sK);
		writeScalar(output, this.xiBalance);
		writeScalar(output, this.sRange);
		writeScalar(output, this.rHatM);
		writeScalar(output, this.rS);
		for (BigInteger peeled : this.compressionPeel) {
			if (peeled != null) writeScalar(output, peeled);
		}
		for (BigInteger scalar : this.compressedZ.getList()) writeScalar(output, scalar);
		return output.toByteArray();
	}

	/* ------------------------------------------------------------------ */
	/* Challenge derivation, identical to MosaicCT_sp.verify().            */

	private BigInteger[] deriveChallenges() {
		List<Commitment> statement = statement();
		BigInteger context = HashUtils.hash(BigInteger.valueOf(this.ringSize),
				BigInteger.valueOf(this.tagCount), BigInteger.valueOf(this.targetCount),
				BigInteger.valueOf(this.beta)).mod(this.n);
		BigInteger y = challenge("MosaicCT_sp/v2/y", context, statement, this.B0, this.Q);
		BigInteger eK = challenge("MosaicCT_sp/v2/eK", y, null);
		VectorB yPowers = VectorB.powerNWithSeed(this.ringSize, y, y, this.n);
		BigInteger z = challengeAvoidingPoles("MosaicCT_sp/v2/z", eK, yPowers,
				this.F, this.Y, this.FT);
		BigInteger c = challenge("MosaicCT_sp/v2/c", z, null, this.Z);
		BigInteger d = challenge("MosaicCT_sp/v2/d", c, null, this.M1, this.M2);
		BigInteger eA = challenge("MosaicCT_sp/v3/eA", d, null, this.QA);
		BigInteger r = challenge("MosaicCT_sp/v3/r", eA, null, this.E, this.Fbal, this.TA);
		BigInteger lambda = scalarChallenge("MosaicCT_sp/v2/lambda", r,
				this.w, this.sK, this.xiBalance, this.sRange, this.rHatM, this.rS);
		BigInteger x = scalarChallenge("MosaicCT_sp/v2/x", lambda,
				this.w, this.sK, this.xiBalance, this.sRange, this.rHatM, this.rS);
		return new BigInteger[] {eK, z, d, eA, r, lambda, x, y, c};
	}

	/* ------------------------------------------------------------------ */
	/* Compression structure, identical to MosaicCT_sp.                    */

	private VectorP compressionG(BigInteger x, BigInteger lambda) {
		BigInteger x3 = x.multiply(x).mod(this.n).multiply(x).mod(this.n);
		BigInteger inverseFour = FOUR.modInverse(this.n);
		VectorP gP = repeated(this.gamma, this.tagCount)
				.mulB(lambda.multiply(inverseFour).negate().mod(this.n));
		VectorP gQ = repeated(this.gamma, this.tagCount)
				.mulB(lambda.multiply(inverseFour).mod(this.n));
		return this.ringGenerators.mulB(x)
				.append(this.rangeGenerators.mulB(x3)).append(gP).append(gQ);
	}

	private VectorP compressionH(BigInteger eK, VectorB yPowers, VectorB ringInverse,
			VectorB cPowers, VectorB rangeWeights, BigInteger d, BigInteger lambda,
			BigInteger x) {
		BigInteger x2 = x.multiply(x).mod(this.n);
		BigInteger x3 = x2.multiply(x).mod(this.n);
		BigInteger d2 = d.multiply(d).mod(this.n);
		VectorP membershipH = repeated(this.kappa, this.ringSize)
				.addP(this.ringGenerators.mulB(BigInteger.ONE.add(eK).mod(this.n)))
				.addP(VectorP.from(this.publicKeys).mulB(yPowers.mulConstant(eK)));
		VectorP balanceH = VectorP.from(this.ringAmounts).mulB(d);
		VectorP ringCoupling = repeated(this.epsilon, this.ringSize)
				.mulB(ringInverse.mulConstant(d2.negate().mod(this.n)));
		VectorP rangeH = this.rangeGenerators.addP(
				repeated(this.commiter.mulGA(BigInteger.ONE), rangeWeights.size())
						.mulB(rangeWeights));
		VectorP tagG = this.tagGeneratorsG.addP(VectorP.from(this.tags).mulB(x))
				.mulB(cPowers.inverse());
		VectorP tagH = this.tagGeneratorsH.mulB(d)
				.addP(repeated(this.epsilon, this.tagCount).mulB(d2));
		BigInteger inverseTwo = TWO.modInverse(this.n);
		VectorP hP = tagG.mulB(inverseTwo).addP(tagH.mulB(inverseTwo));
		VectorP hQ = tagG.mulB(inverseTwo)
				.addP(tagH.mulB(inverseTwo.negate().mod(this.n)));
		return membershipH.mulB(x).addP(balanceH.mulB(x2)).addP(ringCoupling)
				.append(rangeH.mulB(x3)).append(hP).append(hQ);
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
				.add(delta(d.multiply(this.xiBalance).negate().mod(this.n)));
		Commitment rangeRoot = VectorP.from(this.targetAmounts).mulBAndSum(eAPowers)
				.add(this.TA.mul(r)).add(this.QA.mul(r2))
				.add(delta(this.sRange.negate().mod(this.n)));
		Commitment tagRight = this.commiter.mulTag(x.multiply(this.w).mod(this.n))
				.add(VectorP.from(this.tags).sum().mul(x.multiply(z).mod(this.n)))
				.add(this.epsilon.mul(d2.multiply(z).multiply(ringInverse.sum()).mod(this.n)))
				.add(this.Y).add(this.tagGeneratorsG.sum().mul(z))
				.add(this.Z.mul(d)).add(this.E.mul(r))
				.add(this.FT.mul(r.multiply(x).mod(this.n)));
		Commitment tagBatched = tagRight.add(delta(this.rS.negate().mod(this.n)))
				.add(this.gamma.mul(lambda.multiply(cPowers.sum()).mod(this.n)))
				.add(this.M1.mul(lambda.multiply(r).mod(this.n)))
				.add(this.M2.mul(lambda.multiply(r2).mod(this.n)))
				.add(delta(lambda.multiply(this.rHatM).negate().mod(this.n)));
		Commitment publicShift = this.epsilon.mul(
				d2.multiply(z).negate().multiply(ringInverse.sum()).mod(this.n));
		return membershipRoot.mul(x).add(balanceRoot.mul(x2)).add(rangeRoot.mul(x3))
				.add(tagBatched).add(publicShift);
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
		BigInteger result = HashUtils.hash(transcript).mod(this.n);
		return result.signum() == 0 ? BigInteger.ONE : result;
	}

	/* ------------------------------------------------------------------ */
	/* Collaborative helpers.                                              */

	private void applyCrossTerms(ParticipantState left, ParticipantState right, BatchMtA batchMtA) {
		BatchMtA.Shares qShares = batchMtA.multiply(left.id, right.id,
				left.m.getList(), right.m.getList(), this.n);
		BatchMtA.Shares thetaOne = batchMtA.multiply(left.id, right.id,
				left.selection.getList(), right.m.getList(), this.n);
		BatchMtA.Shares thetaTwo = batchMtA.multiply(left.id, right.id,
				left.m.getList(), right.selection.getList(), this.n);
		left.q = left.q.add(VectorB.from(qShares.left(), this.n).mulConstant(TWO));
		right.q = right.q.add(VectorB.from(qShares.right(), this.n).mulConstant(TWO));
		left.theta = left.theta.add(VectorB.from(thetaOne.left(), this.n)
				.add(VectorB.from(thetaTwo.left(), this.n)).mulConstant(TWO));
		right.theta = right.theta.add(VectorB.from(thetaOne.right(), this.n)
				.add(VectorB.from(thetaTwo.right(), this.n)).mulConstant(TWO));
	}

	private VectorB secretShareMerge(List<ParticipantState> states, List<VectorB> sparseVectors,
			int vectorSize, ProtocolNetwork network) {
		List<VectorB> receiverAggregates = new ArrayList<>();
		for (int i = 0; i < states.size(); i++) receiverAggregates.add(VectorB.zeros(vectorSize, this.n));
		for (int senderIndex = 0; senderIndex < states.size(); senderIndex++) {
			List<VectorB> shares = new ArrayList<>();
			VectorB shareSum = VectorB.zeros(vectorSize, this.n);
			for (int receiverIndex = 0; receiverIndex < states.size() - 1; receiverIndex++) {
				VectorB share = VectorB.randoms(vectorSize, this.n);
				shares.add(share);
				shareSum = shareSum.add(share);
			}
			shares.add(sparseVectors.get(senderIndex).sub(shareSum));
			for (int receiverIndex = 0; receiverIndex < states.size(); receiverIndex++) {
				VectorB share = shares.get(receiverIndex);
				if (senderIndex != receiverIndex) {
					network.send(states.get(senderIndex).id, states.get(receiverIndex).id,
							ProtocolWire.scalars(share.getList()));
				}
				receiverAggregates.set(receiverIndex, receiverAggregates.get(receiverIndex).add(share));
			}
		}
		VectorB reconstructed = VectorB.zeros(vectorSize, this.n);
		for (int senderIndex = 0; senderIndex < states.size(); senderIndex++) {
			VectorB aggregate = receiverAggregates.get(senderIndex);
			byte[] encoded = ProtocolWire.scalars(aggregate.getList());
			for (int receiverIndex = 0; receiverIndex < states.size(); receiverIndex++) {
				if (senderIndex != receiverIndex) {
					network.send(states.get(senderIndex).id, states.get(receiverIndex).id, encoded);
				}
			}
			reconstructed = reconstructed.add(aggregate);
		}
		return reconstructed;
	}

	private static void broadcast(ProtocolNetwork network, List<ParticipantState> states, byte[] payload) {
		for (ParticipantState state : states) network.send("COMBINER", state.id, payload);
	}

	/* ------------------------------------------------------------------ */
	/* Small utilities.                                                    */

	private BigInteger localWeightedBlindings(ParticipantState state, VectorB eAPowers) {
		BigInteger result = BigInteger.ZERO;
		for (int i = 0; i < state.targetPositions.size(); i++) {
			result = result.add(eAPowers.getList().get(state.targetPositions.get(i))
					.multiply(state.targetBlindings.getList().get(i))).mod(this.n);
		}
		return result;
	}

	private VectorB scatterRange(VectorB local, List<Integer> targetPositions) {
		List<BigInteger> result = zeroList(this.targetCount * this.beta);
		for (int localTarget = 0; localTarget < targetPositions.size(); localTarget++) {
			int globalTarget = targetPositions.get(localTarget);
			for (int bit = 0; bit < this.beta; bit++) {
				result.set(globalTarget * this.beta + bit, local.getList().get(localTarget * this.beta + bit));
			}
		}
		return VectorB.from(result, this.n);
	}

	private VectorB scatter(VectorB local, int size, List<Integer> positions) {
		if (local.size() != positions.size()) {
			throw new IllegalArgumentException("PAVU mapping and local vector have different lengths");
		}
		List<BigInteger> result = zeroList(size);
		for (int i = 0; i < positions.size(); i++) {
			result.set(positions.get(i), local.getList().get(i));
		}
		return VectorB.from(result, this.n);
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

	private BigInteger challengeAvoidingPoles(String domain, BigInteger previous, VectorB yPowers,
			Commitment... commitments) {
		BigInteger candidate = challenge(domain, previous, null, commitments);
		while (hasPole(yPowers, candidate)) {
			candidate = candidate.add(BigInteger.ONE).mod(this.n);
			if (candidate.signum() == 0) candidate = BigInteger.ONE;
		}
		return candidate;
	}

	private boolean hasPole(VectorB yPowers, BigInteger candidate) {
		for (BigInteger power : yPowers.getList()) {
			if (power.add(candidate).mod(this.n).signum() == 0) return true;
		}
		return false;
	}

	private BigInteger challenge(String domain, BigInteger previous, List<Commitment> prefix,
			Commitment... commitments) {
		List<BigInteger> transcript = new ArrayList<>();
		transcript.add(HashUtils.hash(domain).mod(this.n));
		transcript.add(previous.mod(this.n));
		if (prefix != null) for (Commitment commitment : prefix) transcript.addAll(commitment.getCoordList());
		for (Commitment commitment : commitments) transcript.addAll(commitment.getCoordList());
		BigInteger result = HashUtils.hash(transcript).mod(this.n);
		return result.signum() == 0 ? BigInteger.ONE : result;
	}

	private BigInteger scalarChallenge(String domain, BigInteger previous,
			BigInteger... scalars) {
		List<BigInteger> transcript = new ArrayList<>();
		transcript.add(HashUtils.hash(domain).mod(this.n));
		transcript.add(previous.mod(this.n));
		for (BigInteger scalar : scalars) transcript.add(scalar.mod(this.n));
		BigInteger result = HashUtils.hash(transcript).mod(this.n);
		return result.signum() == 0 ? BigInteger.ONE : result;
	}

	private Commitment auxiliaryBase(String domain) {
		BigInteger order = CommiterConfig.getInstance().getKey().getN();
		BigInteger field = CommiterConfig.getInstance().getKey().getQ();
		ECCurve curve = new ECCurve.Fp(field, BigInteger.ZERO, BigInteger.valueOf(3), order, null);
		return new BouncyCommitment(BouncyKey.mapIntoBN128(HashUtils.hash(domain), curve, field));
	}

	private Commitment rho(BigInteger scalar) { return this.commiter.mulH(scalar); }
	private Commitment delta(BigInteger scalar) { return this.commiter.mulHA(scalar); }
	private Commitment sumPoints(List<Commitment> points) {
		Commitment result = this.commiter.getIdentity();
		for (Commitment point : points) result = result.add(point);
		return result;
	}
	private static VectorB sumVectors(List<VectorB> vectors) {
		VectorB result = null;
		for (VectorB vector : vectors) result = result == null ? vector : result.add(vector);
		return result;
	}

	private VectorP identityPadding(int size) { return repeated(this.commiter.getIdentity(), size); }
	private static VectorP repeated(Commitment point, int size) {
		List<Commitment> points = new ArrayList<>();
		for (int i = 0; i < size; i++) points.add(point);
		return VectorP.from(points);
	}

	private VectorB selectVector(VectorB vector, List<Integer> indices) {
		List<BigInteger> selected = new ArrayList<>();
		for (int index : indices) selected.add(vector.getList().get(index));
		return VectorB.from(selected, this.n);
	}

	private List<Commitment> statement() {
		return concat(this.publicKeys, this.tags, this.ringAmounts, this.targetAmounts);
	}

	private static List<BigInteger> zeroList(int size) {
		List<BigInteger> result = new ArrayList<>(size);
		for (int i = 0; i < size; i++) result.add(BigInteger.ZERO);
		return result;
	}

	private static int nextPowerOfTwo(int value) {
		if (value <= 0) throw new IllegalArgumentException("response dimension must be positive");
		int highest = Integer.highestOneBit(value);
		if (highest == value) return value;
		if (highest > (1 << 30)) throw new IllegalArgumentException("response dimension is too large");
		return highest << 1;
	}

	private static void writePoint(ByteArrayOutputStream output, Commitment commitment) {
		Object value = commitment.getValue();
		if (!(value instanceof ECPoint)) {
			throw new IllegalStateException("MosaicCT_mp compact encoding requires Bouncy Castle ECPoint commitments");
		}
		byte[] encoded = ((ECPoint) value).getEncoded(true);
		if (encoded.length != 33) {
			throw new IllegalStateException("unexpected compressed BN128 point length: " + encoded.length);
		}
		output.write(encoded, 0, encoded.length);
	}

	private static void writeScalar(ByteArrayOutputStream output, BigInteger scalar) {
		byte[] source = scalar.toByteArray();
		int sourceOffset = source.length > 32 ? source.length - 32 : 0;
		int sourceLength = source.length - sourceOffset;
		byte[] encoded = new byte[32];
		System.arraycopy(source, sourceOffset, encoded, encoded.length - sourceLength, sourceLength);
		output.write(encoded, 0, encoded.length);
	}

	@SafeVarargs
	private static List<Commitment> concat(List<Commitment>... lists) {
		List<Commitment> result = new ArrayList<>();
		for (List<Commitment> list : lists) result.addAll(list);
		return result;
	}

	private static void validatePublicInputs(MosaicProtocolConfig config, VectorP ringGenerators,
			VectorP tagGeneratorsG, VectorP tagGeneratorsH, VectorP rangeGenerators,
			List<Commitment> publicKeys, List<Commitment> ringAmounts,
			List<MosaicParticipant> participants,
			PositionAwareVectorUnion pavu, BatchMtA batchMtA) {
		if (config == null || ringGenerators == null || tagGeneratorsG == null
				|| tagGeneratorsH == null || rangeGenerators == null
				|| publicKeys == null || ringAmounts == null || participants == null || pavu == null
				|| batchMtA == null || participants.size() < 3) {
			throw new IllegalArgumentException("MosaicCT_mp requires public inputs and at least three participants");
		}
		if (publicKeys.isEmpty() || ringGenerators.size() != publicKeys.size()
				|| ringAmounts.size() != publicKeys.size()
				|| tagGeneratorsG.size() != config.sourceCount()
				|| tagGeneratorsH.size() != config.sourceCount()
				|| rangeGenerators.size() != config.targetCount() * config.beta()) {
			throw new IllegalArgumentException("MosaicCT_mp generator and statement dimensions do not match");
		}
		Set<String> ids = new HashSet<>();
		Set<Integer> sourceIndices = new HashSet<>();
		int sourceCount = 0;
		int targetCount = 0;
		for (MosaicParticipant participant : participants) {
			if (!ids.add(participant.id())
					|| participant.sources().size() > config.sourceCapacityPerParticipant()
					|| participant.targets().size() > config.targetCapacityPerParticipant()) {
				throw new IllegalArgumentException("duplicate id or participant exceeds public capacity");
			}
			for (MosaicParticipant.Source source : participant.sources()) {
				if (source.ringIndex() >= publicKeys.size() || !sourceIndices.add(source.ringIndex())) {
					throw new IllegalArgumentException("source ring positions must be in range and globally disjoint");
				}
			}
			sourceCount += participant.sources().size();
			targetCount += participant.targets().size();
		}
		if (sourceCount != config.sourceCount() || targetCount != config.targetCount()) {
			throw new IllegalArgumentException("private counts do not match public K and J");
		}
	}

	private final class ParticipantState {
		private final String id;
		private final List<Integer> sourcePositions;
		private final List<Integer> targetPositions;
		private final List<Integer> sourceRingIndices;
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
		private final BigInteger rB = commiter.rand();
		private final BigInteger rQ = commiter.rand();
		private final BigInteger rF = commiter.rand();
		private final BigInteger rW = commiter.rand();
		private final BigInteger rY = commiter.rand();
		private final BigInteger rZ = commiter.rand();
		private final BigInteger rM1 = commiter.rand();
		private final BigInteger rM2 = commiter.rand();
		private final BigInteger rE = commiter.rand();
		private final BigInteger rBalance = commiter.rand();
		private final BigInteger rRange = commiter.rand();
		private final BigInteger rQA = commiter.rand();

		private ParticipantState(MosaicParticipant participant, List<Integer> sourcePositions,
				List<Integer> targetPositions) {
			this.id = participant.id();
			this.sourcePositions = new ArrayList<>(sourcePositions);
			this.targetPositions = new ArrayList<>(targetPositions);
			this.sourceRingIndices = new ArrayList<>();
			List<BigInteger> secrets = new ArrayList<>();
			List<BigInteger> sourceOpeningValues = new ArrayList<>();
			List<BigInteger> selectionValues = zeroList(ringSize);
			for (MosaicParticipant.Source source : participant.sources()) {
				this.sourceRingIndices.add(source.ringIndex());
				secrets.add(source.secretKey());
				sourceOpeningValues.add(source.amountBlinding());
				selectionValues.set(source.ringIndex(), BigInteger.ONE);
			}
			List<BigInteger> targetOpeningValues = new ArrayList<>();
			List<BigInteger> bits = new ArrayList<>();
			for (MosaicParticipant.Target target : participant.targets()) {
				targetOpeningValues.add(target.amountBlinding());
				for (int bit = 0; bit < beta; bit++) {
					bits.add(target.amount().testBit(bit) ? BigInteger.ONE : BigInteger.ZERO);
				}
			}
			this.sourceSecrets = VectorB.from(secrets, n);
			this.sourceBlindings = VectorB.from(sourceOpeningValues, n);
			this.targetBlindings = VectorB.from(targetOpeningValues, n);
			this.selection = VectorB.from(selectionValues, n);
			this.amountBits = VectorB.from(bits, n);
			this.m = VectorB.randoms(ringSize, n);
			this.mV = VectorB.randoms(participant.sources().size(), n);
			this.mF = VectorB.randoms(participant.sources().size(), n);
			this.mA = VectorB.randoms(participant.targets().size() * beta, n);
			this.q = VectorB.zeros(ringSize, n);
			this.theta = VectorB.zeros(ringSize, n);
		}
	}
}
