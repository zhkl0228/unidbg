package net.fornwall.jelf;

import java.util.HashMap;
import java.util.Map;

/**
 * The versions of the symbols of a library, which may define one of the same name for each of its versions, and asks other
 * libraries for one.
 */
class ElfSymbolVersions {

	private static final int GLOBAL = 1; // the index of a symbol without a version, 0 is that of a local one
	private static final int HIDDEN = 0x8000; // set for one that is not the default version
	private static final int VER_FLG_BASE = 1; // an entry that names the library itself

	private final ElfParser parser;
	private final long offset;
	private final ElfStringTable stringTable;

	/** The index of each version that the library defines. */
	private final Map<String, Integer> indexes = new HashMap<>();
	/** The versions that it defines, and those that it needs, by their index. */
	private final Map<Integer, String> names = new HashMap<>();

	/**
	 * @param offset of the index of each symbol
	 */
	ElfSymbolVersions(ElfParser parser, long offset, ElfStringTable stringTable) {
		this.parser = parser;
		this.offset = offset;
		this.stringTable = stringTable;
	}

	/**
	 * @param definition the offset of the first version that the library defines
	 */
	void readDefinitions(long definition, int count) {
		for (int i = 0; i < count; i++) {
			parser.seek(definition);
			int structureVersion = parser.readShort();
			if (structureVersion != 1) {
				throw new ElfException("Unsupported vd_version of version definition " + i + ": " + structureVersion);
			}
			int flags = parser.readShort();
			int index = parser.readShort();
			parser.readShort(); // the number of names: the first one is that of the version, the others are of its parents
			parser.readInt(); // the hash of the name
			long aux = definition + parser.readInt();
			definition += parser.readInt();
			if ((flags & VER_FLG_BASE) == 0) {
				parser.seek(aux);
				String name = stringTable.get(parser.readInt());
				indexes.put(name, index);
				names.put(index, name);
			}
		}
	}

	/**
	 * @param need the offset of the first library that this one needs versions of
	 */
	void readNeeds(long need, int count) {
		for (int i = 0; i < count; i++) {
			parser.seek(need);
			int structureVersion = parser.readShort();
			if (structureVersion != 1) {
				throw new ElfException("Unsupported vn_version of needed library " + i + ": " + structureVersion);
			}
			int numVersions = parser.readShort();
			parser.readInt(); // the name of the library: any may have the symbol
			long aux = need + parser.readInt();
			need += parser.readInt();
			for (int j = 0; j < numVersions; j++) {
				parser.seek(aux);
				parser.readInt(); // the hash of the name
				parser.readShort(); // flags
				int index = parser.readShort();
				names.put(index, stringTable.get(parser.readInt()));
				aux += parser.readInt();
			}
		}
	}

	/**
	 * @return the index that a symbol of the version has: a library that does not define it may still have the symbol, but
	 * without a version
	 */
	int getIndex(String version) {
		return indexes.getOrDefault(version, GLOBAL);
	}

	/**
	 * @return the version that a symbol of this library has, or that it needs, null for one without
	 */
	String getVersion(int symbol) {
		int index = read(symbol) & ~HIDDEN;
		if (index <= GLOBAL) {
			return null;
		}
		String version = names.get(index);
		if (version == null) {
			throw new ElfException("Symbol " + symbol + " has a version that the library neither defines nor needs: " + index);
		}
		return version;
	}

	boolean hasIndex(int symbol, int index) {
		return (read(symbol) & ~HIDDEN) == index;
	}

	boolean isDefault(int symbol) {
		return (read(symbol) & HIDDEN) == 0;
	}

	private int read(int symbol) {
		parser.seek(offset + symbol * 2L);
		return parser.readShort() & 0xffff;
	}

}
