package ringct.multiprover.network;

/** Zero-cost transport for algebra-only tests. */
public final class NoOpProtocolNetwork implements ProtocolNetwork {
	public static final NoOpProtocolNetwork INSTANCE = new NoOpProtocolNetwork();

	private NoOpProtocolNetwork() { }

	@Override
	public void send(String from, String to, byte[] payload) { }

	@Override
	public long transmittedBytes() { return 0L; }

	@Override
	public long transmittedMessages() { return 0L; }

	@Override
	public void resetMetrics() { }

	@Override
	public void close() { }
}
