package ringct.multiprover;

import java.io.Serializable;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** One payer's private share of the global MosaicCT_mp witness. */
public final class MosaicParticipant implements Serializable {
	private static final long serialVersionUID = 1L;
	private final String id;
	private final List<Source> sources;
	private final List<Target> targets;

	public MosaicParticipant(String id, List<Source> sources, List<Target> targets) {
		if (id == null || id.trim().isEmpty() || sources == null || targets == null) {
			throw new IllegalArgumentException("participant id and witness lists are required");
		}
		Set<Integer> localIndices = new HashSet<>();
		for (Source source : sources) {
			if (!localIndices.add(source.ringIndex())) {
				throw new IllegalArgumentException("a participant cannot own the same source twice");
			}
		}
		this.id = id;
		this.sources = Collections.unmodifiableList(new ArrayList<>(sources));
		this.targets = Collections.unmodifiableList(new ArrayList<>(targets));
	}

	public String id() {
		return this.id;
	}

	public List<Source> sources() {
		return this.sources;
	}

	public List<Target> targets() {
		return this.targets;
	}

	public static final class Source implements Serializable {
		private static final long serialVersionUID = 1L;
		private final int ringIndex;
		private final BigInteger secretKey;
		private final BigInteger amountBlinding;

		public Source(int ringIndex, BigInteger secretKey, BigInteger amountBlinding) {
			if (ringIndex < 0 || secretKey == null || amountBlinding == null) {
				throw new IllegalArgumentException("invalid local source witness");
			}
			this.ringIndex = ringIndex;
			this.secretKey = secretKey;
			this.amountBlinding = amountBlinding;
		}

		public int ringIndex() {
			return this.ringIndex;
		}

		public BigInteger secretKey() {
			return this.secretKey;
		}

		public BigInteger amountBlinding() {
			return this.amountBlinding;
		}
	}

	public static final class Target implements Serializable {
		private static final long serialVersionUID = 1L;
		private final BigInteger amount;
		private final BigInteger amountBlinding;

		public Target(BigInteger amount, BigInteger amountBlinding) {
			if (amount == null || amount.signum() < 0 || amountBlinding == null) {
				throw new IllegalArgumentException("invalid local target witness");
			}
			this.amount = amount;
			this.amountBlinding = amountBlinding;
		}

		public BigInteger amount() {
			return this.amount;
		}

		public BigInteger amountBlinding() {
			return this.amountBlinding;
		}
	}
}
