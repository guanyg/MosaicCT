package ringct.multiprover.distributed;

import java.io.Closeable;
import java.io.IOException;
import java.io.Serializable;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/** Full-mesh authenticated-by-identity transport for one MosaicCT_mp experiment. */
final class MosaicPeerNetwork implements Closeable {
	static final class Endpoint {
		final String host;
		final int port;
		Endpoint(String host, int port) {
			if (host == null || host.isEmpty() || port < 1 || port > 65535) {
				throw new IllegalArgumentException("invalid participant endpoint");
			}
			this.host = host;
			this.port = port;
		}
	}

	static final class CounterSnapshot {
		final long sentBytes;
		final long receivedBytes;
		final long sentMessages;
		final long receivedMessages;
		CounterSnapshot(long sentBytes, long receivedBytes,
				long sentMessages, long receivedMessages) {
			this.sentBytes = sentBytes;
			this.receivedBytes = receivedBytes;
			this.sentMessages = sentMessages;
			this.receivedMessages = receivedMessages;
		}
	}

	private final int participantId;
	private final int participantCount;
	private final Map<Integer, MosaicWireChannel> channels = new ConcurrentHashMap<>();

	private MosaicPeerNetwork(int participantId, int participantCount) {
		this.participantId = participantId;
		this.participantCount = participantCount;
	}

	static MosaicPeerNetwork connect(int participantId, Map<Integer, Endpoint> endpoints,
			String fixtureFingerprint) throws Exception {
		if (participantId < 1 || participantId > endpoints.size()) {
			throw new IllegalArgumentException("participant id is outside the configured set");
		}
		for (int id = 1; id <= endpoints.size(); id++) {
			if (!endpoints.containsKey(id)) throw new IllegalArgumentException("participant ids must be contiguous");
		}
		MosaicPeerNetwork result = new MosaicPeerNetwork(participantId, endpoints.size());
		Endpoint local = endpoints.get(participantId);
		try (ServerSocket server = new ServerSocket()) {
			server.setReuseAddress(true);
			server.bind(new InetSocketAddress("0.0.0.0", local.port));
			server.setSoTimeout(180_000);
			System.out.printf("MOSAIC_NODE|participant=P%d|port=%d|status=listening%n",
					participantId, local.port);
			ExecutorService outgoing = Executors.newFixedThreadPool(
					Math.max(1, endpoints.size() - participantId));
			List<Future<?>> futures = new ArrayList<>();
			try {
				for (int peer = participantId + 1; peer <= endpoints.size(); peer++) {
					final int target = peer;
					futures.add(outgoing.submit(() -> {
						try {
							result.connectHigher(target, endpoints.get(target), fixtureFingerprint);
						} catch (Exception exception) {
							throw new RuntimeException(exception);
						}
					}));
				}
				for (int accepted = 0; accepted < participantId - 1; accepted++) {
					Socket socket = server.accept();
					MosaicWireChannel channel = new MosaicWireChannel(socket);
					MosaicWireMessage hello = channel.receive();
					int peer = validateHello(hello, endpoints.size(), fixtureFingerprint);
					if (peer >= participantId || result.channels.putIfAbsent(peer, channel) != null) {
						channel.close();
						throw new IOException("unexpected or duplicate incoming peer P" + peer);
					}
					channel.send(new MosaicWireMessage("PEER_OK"));
				}
				for (Future<?> future : futures) future.get();
			} finally {
				outgoing.shutdownNow();
			}
		}
		if (result.channels.size() != endpoints.size() - 1) {
			result.close();
			throw new IOException("full mesh was not established");
		}
		System.out.printf("MOSAIC_NODE|participant=P%d|peers=%d|status=connected%n",
				participantId, result.channels.size());
		return result;
	}

	private void connectHigher(int peer, Endpoint endpoint, String fingerprint) throws Exception {
		long deadline = System.currentTimeMillis() + 180_000L;
		Exception last = null;
		while (System.currentTimeMillis() < deadline) {
			Socket socket = new Socket();
			try {
				socket.connect(new InetSocketAddress(endpoint.host, endpoint.port), 5_000);
				MosaicWireChannel channel = new MosaicWireChannel(socket);
				Map<String, Serializable> values = new HashMap<>();
				values.put("participant", this.participantId);
				values.put("participants", this.participantCount);
				values.put("fixture", fingerprint);
				channel.send(new MosaicWireMessage("PEER_HELLO", values));
				MosaicWireMessage response = channel.receive();
				if (!"PEER_OK".equals(response.type)) throw new IOException("peer rejected handshake");
				if (this.channels.putIfAbsent(peer, channel) != null) {
					channel.close();
					throw new IOException("duplicate outgoing peer P" + peer);
				}
				return;
			} catch (Exception exception) {
				last = exception;
				try { socket.close(); } catch (IOException ignored) { }
				Thread.sleep(500L);
			}
		}
		throw new IOException("timed out connecting to P" + peer, last);
	}

	private static int validateHello(MosaicWireMessage hello, int participants,
			String fingerprint) throws IOException {
		if (!"PEER_HELLO".equals(hello.type)
				|| hello.get("participants", Integer.class) != participants
				|| !fingerprint.equals(hello.get("fixture", String.class))) {
			throw new IOException("peer fixture or participant-count mismatch");
		}
		return hello.get("participant", Integer.class);
	}

	int participantId() { return this.participantId; }
	int participantCount() { return this.participantCount; }
	boolean isCombiner() { return this.participantId == 1; }

	List<Integer> peers() {
		List<Integer> result = new ArrayList<>(this.channels.keySet());
		Collections.sort(result);
		return result;
	}

	MosaicWireChannel channel(int peer) {
		MosaicWireChannel result = this.channels.get(peer);
		if (result == null) throw new IllegalArgumentException("no channel for P" + peer);
		return result;
	}

	void send(int peer, MosaicWireMessage message) throws IOException { channel(peer).send(message); }
	MosaicWireMessage receive(int peer) throws IOException { return channel(peer).receive(); }

	void broadcast(MosaicWireMessage message) throws IOException {
		for (int peer : peers()) send(peer, message);
	}

	CounterSnapshot snapshot() {
		long sentBytes = 0, receivedBytes = 0, sentMessages = 0, receivedMessages = 0;
		for (MosaicWireChannel channel : this.channels.values()) {
			sentBytes += channel.sentBytes();
			receivedBytes += channel.receivedBytes();
			sentMessages += channel.sentMessages();
			receivedMessages += channel.receivedMessages();
		}
		return new CounterSnapshot(sentBytes, receivedBytes, sentMessages, receivedMessages);
	}

	@Override
	public void close() throws IOException {
		IOException failure = null;
		for (MosaicWireChannel channel : this.channels.values()) {
			try { channel.close(); } catch (IOException exception) { failure = exception; }
		}
		if (failure != null) throw failure;
	}
}
