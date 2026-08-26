package ringct.multiprover.distributed;

import java.io.Serializable;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/** Length-framed, typed message used by the cross-region MosaicCT_mp prototype. */
final class MosaicWireMessage implements Serializable {
	private static final long serialVersionUID = 1L;
	final String type;
	final Map<String, Serializable> values;

	MosaicWireMessage(String type) {
		this(type, Collections.emptyMap());
	}

	MosaicWireMessage(String type, Map<String, ? extends Serializable> values) {
		if (type == null || type.isEmpty() || values == null) {
			throw new IllegalArgumentException("invalid Mosaic wire message");
		}
		this.type = type;
		this.values = Collections.unmodifiableMap(new HashMap<>(values));
	}

	@SuppressWarnings("unchecked")
	<T extends Serializable> T get(String name, Class<T> type) {
		Serializable value = this.values.get(name);
		if (!type.isInstance(value)) {
			throw new IllegalArgumentException("missing or invalid field " + name + " in " + this.type);
		}
		return (T) value;
	}
}
