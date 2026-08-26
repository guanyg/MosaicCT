package ringct.multiprover.network;

/** Application-message transport used by collaborative protocol backends. */
public interface ProtocolNetwork extends AutoCloseable {

	void send(String from, String to, byte[] payload);

	long transmittedBytes();

	long transmittedMessages();

	void resetMetrics();

	@Override
	void close();
}
