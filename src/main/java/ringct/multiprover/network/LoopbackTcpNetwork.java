package ringct.multiprover.network;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Real TCP transport on 127.0.0.1 with one listening endpoint per protocol
 * participant. Connections are persistent and every frame is acknowledged, so
 * proof timing includes socket writes, reads and an optional one-way latency.
 */
public final class LoopbackTcpNetwork implements ProtocolNetwork {
	private final Map<String, Endpoint> endpoints = new HashMap<>();
	private final Map<String, Connection> connections = new ConcurrentHashMap<>();
	private final ExecutorService receivers = Executors.newCachedThreadPool();
	private final AtomicLong bytes = new AtomicLong();
	private final AtomicLong messages = new AtomicLong();
	private final long oneWayLatencyMillis;
	private volatile boolean closed;

	public LoopbackTcpNetwork(List<String> nodeIds, long oneWayLatencyMillis) {
		if (nodeIds == null || nodeIds.size() < 2 || oneWayLatencyMillis < 0) {
			throw new IllegalArgumentException("TCP simulation needs at least two nodes and non-negative latency");
		}
		try {
			for (String nodeId : nodeIds) {
				if (nodeId == null || nodeId.isEmpty() || this.endpoints.containsKey(nodeId)) {
					throw new IllegalArgumentException("network node identifiers must be unique and non-empty");
				}
				ServerSocket server = new ServerSocket(0, 64, InetAddress.getLoopbackAddress());
				Endpoint endpoint = new Endpoint(server);
				this.endpoints.put(nodeId, endpoint);
				this.receivers.submit(() -> acceptLoop(endpoint));
			}
		} catch (IOException exception) {
			close();
			throw new IllegalStateException("cannot start loopback TCP endpoints", exception);
		}
		this.oneWayLatencyMillis = oneWayLatencyMillis;
	}

	@Override
	public void send(String from, String to, byte[] payload) {
		if (this.closed || payload == null || !this.endpoints.containsKey(from) || !this.endpoints.containsKey(to)) {
			throw new IllegalArgumentException("invalid or closed protocol network transfer");
		}
		if (from.equals(to)) return;
		String key = from + "\u0000" + to;
		Connection connection = this.connections.computeIfAbsent(key, ignored -> connect(to));
		synchronized (connection) {
			try {
				if (this.oneWayLatencyMillis > 0) Thread.sleep(this.oneWayLatencyMillis);
				connection.output.writeInt(payload.length);
				connection.output.write(payload);
				connection.output.flush();
				int acknowledgement = connection.input.readInt();
				if (acknowledgement != payload.length) throw new IOException("invalid TCP frame acknowledgement");
				if (this.oneWayLatencyMillis > 0) Thread.sleep(this.oneWayLatencyMillis);
				this.bytes.addAndGet(payload.length);
				this.messages.incrementAndGet();
			} catch (IOException exception) {
				throw new IllegalStateException("loopback TCP transfer failed", exception);
			} catch (InterruptedException exception) {
				Thread.currentThread().interrupt();
				throw new IllegalStateException("loopback TCP transfer interrupted", exception);
			}
		}
	}

	@Override
	public long transmittedBytes() { return this.bytes.get(); }

	@Override
	public long transmittedMessages() { return this.messages.get(); }

	@Override
	public void resetMetrics() {
		this.bytes.set(0L);
		this.messages.set(0L);
	}

	@Override
	public void close() {
		if (this.closed) return;
		this.closed = true;
		for (Connection connection : new ArrayList<>(this.connections.values())) connection.close();
		for (Endpoint endpoint : this.endpoints.values()) {
			try { endpoint.server.close(); } catch (IOException ignored) { }
		}
		this.receivers.shutdownNow();
		try { this.receivers.awaitTermination(2, TimeUnit.SECONDS); }
		catch (InterruptedException exception) { Thread.currentThread().interrupt(); }
	}

	private Connection connect(String to) {
		try {
			Socket socket = new Socket(InetAddress.getLoopbackAddress(), this.endpoints.get(to).server.getLocalPort());
			socket.setTcpNoDelay(true);
			return new Connection(socket);
		} catch (IOException exception) {
			throw new IllegalStateException("cannot connect loopback TCP endpoint " + to, exception);
		}
	}

	private void acceptLoop(Endpoint endpoint) {
		while (!this.closed) {
			try {
				Socket socket = endpoint.server.accept();
				socket.setTcpNoDelay(true);
				this.receivers.submit(() -> receiveFrames(socket));
			} catch (SocketException exception) {
				if (!this.closed) throw new IllegalStateException(exception);
			} catch (IOException exception) {
				if (!this.closed) throw new IllegalStateException(exception);
			}
		}
	}

	private void receiveFrames(Socket socket) {
		try (Socket accepted = socket;
				DataInputStream input = new DataInputStream(new BufferedInputStream(accepted.getInputStream()));
				DataOutputStream output = new DataOutputStream(new BufferedOutputStream(accepted.getOutputStream()))) {
			while (!this.closed) {
				int length;
				try { length = input.readInt(); } catch (EOFException exception) { return; }
				if (length < 0 || length > 256 * 1024 * 1024) throw new IOException("invalid frame length");
				byte[] payload = new byte[length];
				input.readFully(payload);
				output.writeInt(length);
				output.flush();
			}
		} catch (IOException exception) {
			if (!this.closed) throw new IllegalStateException("loopback receiver failed", exception);
		}
	}

	private static final class Endpoint {
		private final ServerSocket server;
		private Endpoint(ServerSocket server) { this.server = server; }
	}

	private static final class Connection {
		private final Socket socket;
		private final DataInputStream input;
		private final DataOutputStream output;
		private Connection(Socket socket) throws IOException {
			this.socket = socket;
			this.input = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
			this.output = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
		}
		private void close() {
			try { this.socket.close(); } catch (IOException ignored) { }
		}
	}
}
