package ringct.multiprover.distributed;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.net.Socket;

/** Bidirectional application framing with exact payload accounting. */
final class MosaicWireChannel implements Closeable {
	private static final int MAX_FRAME = 256 * 1024 * 1024;
	private final Socket socket;
	private final DataInputStream input;
	private final DataOutputStream output;
	private long sentBytes;
	private long receivedBytes;
	private long sentMessages;
	private long receivedMessages;

	MosaicWireChannel(Socket socket) throws IOException {
		this.socket = socket;
		this.socket.setTcpNoDelay(true);
		this.input = new DataInputStream(socket.getInputStream());
		this.output = new DataOutputStream(socket.getOutputStream());
	}

	synchronized void send(MosaicWireMessage message) throws IOException {
		ByteArrayOutputStream buffer = new ByteArrayOutputStream();
		try (ObjectOutputStream objects = new ObjectOutputStream(buffer)) {
			objects.writeObject(message);
		}
		byte[] payload = buffer.toByteArray();
		if (payload.length > MAX_FRAME) throw new IOException("Mosaic frame is too large");
		this.output.writeInt(payload.length);
		this.output.write(payload);
		this.output.flush();
		this.sentBytes += payload.length;
		this.sentMessages++;
	}

	MosaicWireMessage receive() throws IOException {
		int length = this.input.readInt();
		if (length < 0 || length > MAX_FRAME) throw new IOException("invalid Mosaic frame length");
		byte[] payload = new byte[length];
		this.input.readFully(payload);
		this.receivedBytes += length;
		this.receivedMessages++;
		try (ObjectInputStream objects = new ObjectInputStream(new ByteArrayInputStream(payload))) {
			Object value = objects.readObject();
			if (!(value instanceof MosaicWireMessage)) throw new IOException("unexpected Mosaic frame type");
			return (MosaicWireMessage) value;
		} catch (ClassNotFoundException exception) {
			throw new IOException("cannot decode Mosaic frame", exception);
		}
	}

	long sentBytes() { return this.sentBytes; }
	long receivedBytes() { return this.receivedBytes; }
	long sentMessages() { return this.sentMessages; }
	long receivedMessages() { return this.receivedMessages; }

	@Override
	public void close() throws IOException { this.socket.close(); }
}
