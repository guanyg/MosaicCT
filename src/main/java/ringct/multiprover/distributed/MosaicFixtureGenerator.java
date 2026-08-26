package ringct.multiprover.distributed;

import java.io.FileOutputStream;
import java.io.ObjectOutputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import commitment.Commitment;
import commitment.Commiter;
import config.CommiterConfig;

/** Generates one public fixture and one witness-only file per participant. */
public final class MosaicFixtureGenerator {
	private MosaicFixtureGenerator() { }

	public static void main(String[] args) throws Exception {
		if (args.length != 6) {
			throw new IllegalArgumentException("usage: outputDir M N K J beta");
		}
		Path output = Paths.get(args[0]).toAbsolutePath().normalize();
		int parties = Integer.parseInt(args[1]);
		int ringSize = Integer.parseInt(args[2]);
		int sourceCount = Integer.parseInt(args[3]);
		int targetCount = Integer.parseInt(args[4]);
		int beta = Integer.parseInt(args[5]);
		if (parties < 2 || ringSize < sourceCount || sourceCount < parties
				|| targetCount < parties || sourceCount % parties != 0
				|| targetCount % parties != 0 || beta <= 0) {
			throw new IllegalArgumentException(
					"fixture requires M>=2, N>=K>=M, J>=M, and K/J divisible by M");
		}
		Files.createDirectories(output);
		MosaicPointCodec.initializeCommonParameters();
		Commiter commiter = CommiterConfig.getInstance().getCommiter();
		BigInteger order = CommiterConfig.getInstance().getKey().getN();
		SecureRandom random = new SecureRandom();
		int maximumTargetAmount = beta >= 20 ? 1_000_000 : Math.max(1, (1 << beta) - 1);
		int sourcesPerParticipant = sourceCount / parties;
		int targetsPerParticipant = targetCount / parties;
		int maximumAmount = (int) Math.min(maximumTargetAmount,
				(long) maximumTargetAmount * targetsPerParticipant / sourcesPerParticipant);

		List<Integer> positions = new ArrayList<>();
		for (int i = 0; i < ringSize; i++) positions.add(i);
		Collections.shuffle(positions, random);
		positions = new ArrayList<>(positions.subList(0, sourceCount));
		List<BigInteger> secrets = new ArrayList<>();
		List<BigInteger> blindings = new ArrayList<>();
		List<BigInteger> amounts = new ArrayList<>();
		for (int i = 0; i < ringSize; i++) {
			secrets.add(randomScalar(order, random));
			blindings.add(randomScalar(order, random));
			amounts.add(BigInteger.valueOf(1L + random.nextInt(maximumAmount)));
		}
		List<List<MosaicExperimentFixture.Source>> sources = new ArrayList<>();
		List<List<MosaicExperimentFixture.Target>> targets = new ArrayList<>();
		for (int party = 0; party < parties; party++) {
			sources.add(new ArrayList<>());
			targets.add(new ArrayList<>());
		}
		int minimumSourceAmount = Math.max(1,
				(targetsPerParticipant + sourcesPerParticipant - 1) / sourcesPerParticipant);
		if (minimumSourceAmount > maximumAmount) {
			throw new IllegalArgumentException("beta is too small for positive per-participant targets");
		}
		for (int index = 0; index < sourceCount; index++) {
			int party = index % parties;
			int ringIndex = positions.get(index);
			BigInteger amount = BigInteger.valueOf(minimumSourceAmount
					+ random.nextInt(maximumAmount - minimumSourceAmount + 1));
			amounts.set(ringIndex, amount);
			sources.get(party).add(new MosaicExperimentFixture.Source(ringIndex,
					secrets.get(ringIndex), blindings.get(ringIndex)));
		}
		for (int party = 0; party < parties; party++) {
			BigInteger localTotal = BigInteger.ZERO;
			for (MosaicExperimentFixture.Source source : sources.get(party)) {
				localTotal = localTotal.add(amounts.get(source.ringIndex));
			}
			for (BigInteger amount : splitEvenly(localTotal, targetsPerParticipant)) {
				targets.get(party).add(new MosaicExperimentFixture.Target(amount,
						randomScalar(order, random)));
			}
		}
		List<Commitment> publicKeys = new ArrayList<>();
		List<Commitment> ringAmounts = new ArrayList<>();
		for (int i = 0; i < ringSize; i++) {
			publicKeys.add(commiter.mulG(secrets.get(i)));
			ringAmounts.add(commiter.commitToA(amounts.get(i), blindings.get(i)));
		}
		int sourceCapacity = sources.stream().mapToInt(List::size).max().orElseThrow();
		int targetCapacity = targets.stream().mapToInt(List::size).max().orElseThrow();
		MosaicExperimentFixture.PublicData publicData = new MosaicExperimentFixture.PublicData(
				parties, ringSize, sourceCount, targetCount, beta, sourceCapacity,
				targetCapacity, MosaicPointCodec.encodeList(publicKeys),
				MosaicPointCodec.encodeList(ringAmounts));
		write(output.resolve("public.bin"), publicData);
		for (int party = 0; party < parties; party++) {
			write(output.resolve("P" + (party + 1) + ".bin"),
					new MosaicExperimentFixture.PrivateData("P" + (party + 1),
							sources.get(party), targets.get(party)));
		}
		System.out.printf("FIXTURE|path=%s|M=%d|N=%d|K=%d|J=%d|beta=%d%n",
				output, parties, ringSize, sourceCount, targetCount, beta);
	}

	private static BigInteger randomScalar(BigInteger modulus, SecureRandom random) {
		BigInteger value;
		do { value = new BigInteger(modulus.bitLength(), random); }
		while (value.compareTo(modulus) >= 0);
		return value;
	}

	private static List<BigInteger> splitEvenly(BigInteger total, int pieces) {
		BigInteger[] quotientAndRemainder = total.divideAndRemainder(BigInteger.valueOf(pieces));
		if (quotientAndRemainder[0].signum() <= 0) {
			throw new IllegalArgumentException("source amount is too small for positive targets");
		}
		List<BigInteger> result = new ArrayList<>(pieces);
		int remainder = quotientAndRemainder[1].intValueExact();
		for (int i = 0; i < pieces; i++) {
			result.add(quotientAndRemainder[0].add(i < remainder
					? BigInteger.ONE : BigInteger.ZERO));
		}
		return result;
	}

	private static void write(Path path, Object value) throws Exception {
		try (ObjectOutputStream output = new ObjectOutputStream(new FileOutputStream(path.toFile()))) {
			output.writeObject(value);
		}
	}
}
