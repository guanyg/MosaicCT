package ringct.multiprover.distributed;

import java.io.IOException;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/** All-pairs BatchMtA; each pair batches Q and both theta products in one request. */
final class MultiPartyPaillierMtA implements AutoCloseable {
	static final class CrossTermShares {
		final List<BigInteger> q;
		final List<BigInteger> thetaOne;
		final List<BigInteger> thetaTwo;
		CrossTermShares(List<BigInteger> q, List<BigInteger> thetaOne,
				List<BigInteger> thetaTwo) {
			this.q = q;
			this.thetaOne = thetaOne;
			this.thetaTwo = thetaTwo;
		}
	}

	private final MosaicPeerNetwork network;
	private final TwoPartyPaillierMtA localKey;
	private final Map<Integer, TwoPartyPaillierMtA.RemoteSetup> remoteSetups = new HashMap<>();
	private final ExecutorService networkExecutor;
	private final ExecutorService cryptoExecutor;

	MultiPartyPaillierMtA(MosaicPeerNetwork network, int modulusBits, int statisticalBits) {
		this.network = network;
		this.networkExecutor = Executors.newCachedThreadPool();
		this.cryptoExecutor = Executors.newFixedThreadPool(Math.max(1,
				Integer.getInteger("mosaic.mta.threads", Runtime.getRuntime().availableProcessors())));
		this.localKey = network.participantId() < network.participantCount()
				? new TwoPartyPaillierMtA(modulusBits, statisticalBits, this.cryptoExecutor) : null;
	}

	void setup() throws Exception {
		List<Future<SetupResult>> futures = new ArrayList<>();
		for (int peer : this.network.peers()) {
			futures.add(this.networkExecutor.submit(() -> setupPeer(peer)));
		}
		for (Future<SetupResult> future : futures) {
			SetupResult result = future.get();
			if (result.remote != null) this.remoteSetups.put(result.peer, result.remote);
		}
		System.out.printf("MOSAIC_MTA|backend=paillier-crt|participant=P%d|pairs=%d|batch=3N|cryptoThreads=%d|trustedSetup=false|status=ready%n",
				this.network.participantId(), this.network.peers().size(),
				Integer.getInteger("mosaic.mta.threads", Runtime.getRuntime().availableProcessors()));
	}

	private SetupResult setupPeer(int peer) throws IOException {
		if (this.network.participantId() < peer) {
			this.localKey.announce(this.network.channel(peer));
			return new SetupResult(peer, null);
		}
		MosaicWireMessage setup = this.network.receive(peer);
		if (!"MTA_SETUP".equals(setup.type)) throw new IOException("MtA setup missing from P" + peer);
		return new SetupResult(peer,
				TwoPartyPaillierMtA.acceptSetup(this.network.channel(peer), setup));
	}

	CrossTermShares compute(List<BigInteger> m, List<BigInteger> selection,
			BigInteger fieldModulus) throws Exception {
		if (m.size() != selection.size()) throw new IllegalArgumentException("MtA vector dimensions differ");
		List<Future<PairShare>> futures = new ArrayList<>();
		for (int peer : this.network.peers()) {
			futures.add(this.networkExecutor.submit(pairTask(peer, m, selection, fieldModulus)));
		}
		List<BigInteger> q = zeros(m.size());
		List<BigInteger> thetaOne = zeros(m.size());
		List<BigInteger> thetaTwo = zeros(m.size());
		for (Future<PairShare> future : futures) {
			PairShare share = future.get();
			for (int i = 0; i < m.size(); i++) {
				q.set(i, q.get(i).add(share.values.get(i)).mod(fieldModulus));
				thetaOne.set(i, thetaOne.get(i)
						.add(share.values.get(m.size() + i)).mod(fieldModulus));
				thetaTwo.set(i, thetaTwo.get(i)
						.add(share.values.get(2 * m.size() + i)).mod(fieldModulus));
			}
		}
		return new CrossTermShares(q, thetaOne, thetaTwo);
	}

	@Override
	public void close() {
		this.networkExecutor.shutdownNow();
		this.cryptoExecutor.shutdownNow();
	}

	private Callable<PairShare> pairTask(int peer, List<BigInteger> m,
			List<BigInteger> selection, BigInteger fieldModulus) {
		return () -> {
			String label = "PAIR_" + Math.min(this.network.participantId(), peer)
					+ "_" + Math.max(this.network.participantId(), peer);
			List<BigInteger> values;
			if (this.network.participantId() < peer) {
				values = this.localKey.multiply(this.network.channel(peer), label,
						concat(m, selection, m), fieldModulus);
			} else {
				MosaicWireMessage request = this.network.receive(peer);
				if (!"MTA_REQUEST".equals(request.type)) {
					throw new IOException("MtA request missing from P" + peer);
				}
				values = TwoPartyPaillierMtA.respond(this.network.channel(peer), request,
						this.remoteSetups.get(peer), concat(m, m, selection), this.cryptoExecutor);
			}
			if (values.size() != 3 * m.size()) throw new IOException("invalid all-pairs MtA result");
			return new PairShare(values);
		};
	}

	private static List<BigInteger> concat(List<BigInteger> first,
			List<BigInteger> second, List<BigInteger> third) {
		List<BigInteger> result = new ArrayList<>(first.size() + second.size() + third.size());
		result.addAll(first);
		result.addAll(second);
		result.addAll(third);
		return result;
	}

	private static List<BigInteger> zeros(int size) {
		List<BigInteger> result = new ArrayList<>(size);
		for (int i = 0; i < size; i++) result.add(BigInteger.ZERO);
		return result;
	}

	private static final class SetupResult {
		final int peer;
		final TwoPartyPaillierMtA.RemoteSetup remote;
		SetupResult(int peer, TwoPartyPaillierMtA.RemoteSetup remote) {
			this.peer = peer;
			this.remote = remote;
		}
	}

	private static final class PairShare {
		final List<BigInteger> values;
		PairShare(List<BigInteger> values) { this.values = values; }
	}
}
