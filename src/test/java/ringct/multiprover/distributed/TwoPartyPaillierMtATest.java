package ringct.multiprover.distributed;

import static org.junit.Assert.assertEquals;

import java.math.BigInteger;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.junit.Test;

public class TwoPartyPaillierMtATest {
	private static final BigInteger FIELD = new BigInteger(
			"21888242871839275222246405745257275088548364400416034343698204186575808495617");

	@Test
	public void loopbackSharesReconstructEveryCoordinate() throws Exception {
		int size = Integer.getInteger("mosaic.mta.testSize", 3);
		int modulusBits = Integer.getInteger("mosaic.mta.testModulusBits", 1024);
		int threads = Integer.getInteger("mosaic.mta.testThreads",
				Runtime.getRuntime().availableProcessors());
		List<BigInteger> leftInput = new ArrayList<>();
		List<BigInteger> rightInput = new ArrayList<>();
		for (int i = 0; i < size; i++) {
			leftInput.add(testScalar(i, 17));
			rightInput.add(testScalar(i, 31));
		}

		ExecutorService networkExecutor = Executors.newSingleThreadExecutor();
		ExecutorService cryptoExecutor = Executors.newFixedThreadPool(threads);
		try (ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
				Socket leftSocket = new Socket(InetAddress.getLoopbackAddress(), listener.getLocalPort());
				Socket rightSocket = listener.accept();
				MosaicWireChannel leftChannel = new MosaicWireChannel(leftSocket);
				MosaicWireChannel rightChannel = new MosaicWireChannel(rightSocket)) {
			TwoPartyPaillierMtA left = new TwoPartyPaillierMtA(modulusBits, 80, cryptoExecutor);
			Future<TwoPartyPaillierMtA.RemoteSetup> setup = networkExecutor.submit(() -> {
				MosaicWireMessage message = rightChannel.receive();
				return TwoPartyPaillierMtA.acceptSetup(rightChannel, message);
			});
			left.announce(leftChannel);
			TwoPartyPaillierMtA.RemoteSetup remote = setup.get();

			long started = System.nanoTime();
			Future<List<BigInteger>> rightShares = networkExecutor.submit(() -> {
				MosaicWireMessage request = rightChannel.receive();
				return TwoPartyPaillierMtA.respond(rightChannel, request, remote, rightInput, cryptoExecutor);
			});
			List<BigInteger> leftShares = left.multiply(leftChannel, "TEST", leftInput, FIELD);
			List<BigInteger> right = rightShares.get();
			long elapsed = System.nanoTime() - started;
			for (int i = 0; i < size; i++) {
				assertEquals(leftInput.get(i).multiply(rightInput.get(i)).mod(FIELD),
						leftShares.get(i).add(right.get(i)).mod(FIELD));
			}
			System.out.printf("MTA_MICROBENCH|coordinates=%d|modulusBits=%d|threads=%d|elapsedMs=%.3f%n",
					size, modulusBits, threads, elapsed / 1_000_000.0);
		} finally {
			networkExecutor.shutdownNow();
			cryptoExecutor.shutdownNow();
		}
	}

	private static BigInteger testScalar(int index, int offset) {
		if (index == 0) return BigInteger.ZERO;
		if (index == 1) return FIELD.subtract(BigInteger.ONE);
		if (index == 2) return FIELD.shiftRight(1);
		BigInteger small = BigInteger.valueOf((long) offset + index).pow(3).mod(FIELD);
		return (index & 1) == 0 ? small : FIELD.subtract(BigInteger.ONE).subtract(small);
	}
}
