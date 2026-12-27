package net.fornwall.jelf;

import java.util.HashMap;
import java.util.Map;

/**
 * The versions of the symbols of a library, which may define one of the same name for each of its versions.
 */
class ElfSymbolVersions {

	private static final int GLOBAL = 1; // the index of a symbol without a version
	private static final int HIDDEN = 0x8000; // set for one that is not the default version
	private static final int VER_FLG_BASE = 1; // an entry that names the library itself

	private final ElfParser parser;
	private final long offset;
	private final Map<String, Integer> indexes = new HashMap<>();

	/**
	 * @param offset            of the index of each symbol
	 * @param definitionsOffset of the versions that the library defines
	 * @param numDefinitions    0 for one that only has those of the symbols it needs
	 */
	ElfSymbolVersions(ElfParser parser, long offset, long definitionsOffset, int numDefinitions, ElfStringTable stringTable) {
		this.parser = parser;
		this.offset = offset;

		long definition = definitionsOffset;
		for (int i = 0; i < numDefinitions; i++) {
			parser.seek(definition);
			int structureVersion = parser.readShort();
			if (structureVersion != 1) {
				throw new ElfException("Unsupported vd_version of version definition " + i + ": " + structureVersion);
			}
			int flags = parser.readShort();
			int index = parser.readShort();
			parser.readShort(); // the number of names: the first one is that of the version, the others are of its parents
			parser.readInt(); // the hash of the name
			long names = definition + parser.readInt();
			definition += parser.readInt();
			if ((flags & VER_FLG_BASE) == 0) {
				parser.seek(names);
				indexes.put(stringTable.get(parser.readInt()), index);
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
