package net.fornwall.jelf;

import com.github.unidbg.linux.EmptySymbolLocator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;

/**
 * <a href="http://www.sco.com/developers/gabi/latest/ch5.dynamic.html#dynamic_section">dynamic.html</a>
 * "If an object file participates in dynamic linking, its program header table will have an element of type PT_DYNAMIC. This ``segment'' contains the .dynamic
 * section. A special symbol, _DYNAMIC, labels the section, which contains an array of the following structures."
 *
 * <pre>
 * typedef struct { Elf32_Sword d_tag; union { Elf32_Word d_val; Elf32_Addr d_ptr; } d_un; } Elf32_Dyn;
 * extern Elf32_Dyn _DYNAMIC[];
 *
 * typedef struct { Elf64_Sxword d_tag; union { Elf64_Xword d_val; Elf64_Addr d_ptr; } d_un; } Elf64_Dyn;
 * extern Elf64_Dyn _DYNAMIC[];
 * </pre>
 *
 * <pre>
 * http://www.sco.com/developers/gabi/latest/ch5.dynamic.html:
 *
 * Name	        		Value		d_un		Executable	Shared Object
 * ----------------------------------------------------------------------
 * DT_NULL	    		0			ignored		mandatory	mandatory
 * DT_NEEDED			1			d_val		optional	optional
 * DT_PLTRELSZ			2			d_val		optional	optional
 * DT_PLTGOT			3			d_ptr		optional	optional
 * DT_HASH				4			d_ptr		mandatory	mandatory
 * DT_STRTAB			5			d_ptr		mandatory	mandatory
 * DT_SYMTAB			6			d_ptr		mandatory	mandatory
 * DT_RELA				7			d_ptr		mandatory	optional
 * DT_RELASZ			8			d_val		mandatory	optional
 * DT_RELAENT			9			d_val		mandatory	optional
 * DT_STRSZ				10			d_val		mandatory	mandatory
 * DT_SYMENT			11			d_val		mandatory	mandatory
 * DT_INIT  			12			d_ptr		optional	optional
 * DT_FINI	    		13			d_ptr		optional	optional
 * DT_SONAME			14			d_val		ignored		optional
 * DT_RPATH*			15			d_val		optional	ignored
 * DT_SYMBOLIC*			16			ignored		ignored		optional
 * DT_REL	    		17			d_ptr		mandatory	optional
 * DT_RELSZ	    		18			d_val		mandatory	optional
 * DT_RELENT			19			d_val		mandatory	optional
 * DT_PLTREL			20			d_val		optional	optional
 * DT_DEBUG	    		21			d_ptr		optional	ignored
 * DT_TEXTREL*			22			ignored		optional	optional
 * DT_JMPREL			23			d_ptr		optional	optional
 * DT_BIND_NOW*			24			ignored		optional	optional
 * DT_INIT_ARRAY		25			d_ptr		optional	optional
 * DT_FINI_ARRAY		26			d_ptr		optional	optional
 * DT_INIT_ARRAYSZ		27			d_val		optional	optional
 * DT_FINI_ARRAYSZ		28			d_val		optional	optional
 * DT_RUNPATH			29			d_val		optional	optional
 * DT_FLAGS				30			d_val		optional	optional
 * DT_ENCODING			32			unspecified	unspecified	unspecified
 * DT_PREINIT_ARRAY		32			d_ptr		optional	ignored
 * DT_PREINIT_ARRAYSZ	33			d_val		optional	ignored
 * DT_LOOS				0x6000000D	unspecified	unspecified	unspecified
 * DT_HIOS				0x6ffff000	unspecified	unspecified	unspecified
 * DT_LOPROC			0x70000000	unspecified	unspecified	unspecified
 * DT_HIPROC			0x7fffffff	unspecified	unspecified	unspecified
 * </pre>
 */
public class ElfDynamicStructure {

	private static final Logger log = LoggerFactory.getLogger(ElfDynamicStructure.class);

	private static final int DT_NULL = 0;
	private static final int DT_NEEDED = 1;
	private static final int DT_PLTRELSZ = 2;
	public static final int DT_PLTGOT = 3;
	private static final int DT_HASH = 4;
	/** DT_STRTAB entry holds the address, not offset, of the dynamic string table. */
	private static final int DT_STRTAB = 5;
	private static final int DT_SYMTAB = 6;
	public static final int DT_RELA = 7;
	public static final int DT_RELASZ = 8;
	public static final int DT_RELAENT = 9;
	/** The size in bytes of the {@link #DT_STRTAB} string table. */
	private static final int DT_STRSZ = 10;
	private static final int DT_SYMENT = 11;
	private static final int DT_INIT = 12;
	public static final int DT_FINI = 13;
	private static final int DT_SONAME = 14;
	public static final int DT_RPATH = 15;
	private static final int DT_REL = 17;
	private static final int DT_RELSZ = 18;
	private static final int DT_RELENT = 19;
    private static final int DT_JMPREL = 23;
	private static final int DT_INIT_ARRAY = 25;
	private static final int DT_FINI_ARRAY = 26;
	private static final int DT_INIT_ARRAYSZ = 27;
	private static final int DT_FINI_ARRAYSZ = 28;
	public static final int DT_RUNPATH = 29;
	private static final int DT_PREINIT_ARRAY = 32;
	private static final int DT_PREINIT_ARRAYSZ = 33;
	private static final int DT_RELRSZ = 35;
	private static final int DT_RELR = 36;
	private static final int DT_RELRENT = 37;
	private static final int DT_VERSYM = 0x6ffffff0;
	private static final int DT_GNU_HASH = 0x6ffffef5;
	private static final int DT_RELACOUNT = 0x6ffffff9;
	private static final int DT_RELCOUNT = 0x6ffffffa;
	private static final int DT_FLAGS_1 = 0x6ffffffb;
	private static final int DT_VERDEF = 0x6ffffffc; /* Address of version definition */
	private static final int DT_VERDEFNUM = 0x6ffffffd; /* Number of version definitions */
	private static final int DT_VERNEED = 0x6ffffffe; /* Address of the versions that it needs of other libraries */
	private static final int DT_VERNEEDNUM = 0x6fffffff; /* Number of these libraries */
	private static final int DT_AUXILIARY = 0x7ffffffd;

	private static final int DT_ANDROID_REL = 0x6000000f;
	private static final int DT_ANDROID_RELSZ = 0x60000010;
	private static final int DT_ANDROID_RELA = 0x60000011;
	private static final int DT_ANDROID_RELASZ = 0x60000012;
	/** The numbers DT_RELR and the others had until Android 11 */
	private static final int DT_ANDROID_RELR = 0x6fffe000;
	private static final int DT_ANDROID_RELRSZ = 0x6fffe001;
	private static final int DT_ANDROID_RELRENT = 0x6fffe003;
	private static final int SHT_ARM_EXIDX = 0x70000001; /* Exception index table. */

	/** Some values of {@link #DT_FLAGS_1}. */
	public static final int DF_1_NOW = 0x00000001; /* Set RTLD_NOW for this object. */
	public static final int DF_1_GLOBAL = 0x00000002; /* Set RTLD_GLOBAL for this object. */
	public static final int DF_1_GROUP = 0x00000004; /* Set RTLD_GROUP for this object. */
	public static final int DF_1_NODELETE = 0x00000008; /* Set RTLD_NODELETE for this object. */
	public static final int DF_1_PIE = 0x08000000; /* A program that may be loaded anywhere. */

	/** For the {@link #DT_STRTAB}. Mandatory. */
	public long dt_strtab_offset;
	/** For the {@link #DT_STRSZ}. Mandatory. */
	private int dt_strtab_size;

	private MemoizedObject<ElfStringTable> dtStringTable;
	private final int[] dtNeeded;
	public final int soName;
	private final int init;
	private long initArrayOffset, preInitArrayOffset;
	private int initArraySize, preInitArraySize;
	private long fini, finiArrayOffset;
	private int finiArraySize;
	private int flags1;
	private MemoizedObject<ElfInitArray> initArray, preInitArray;
	private MemoizedObject<ElfSymbolStructure> symbolStructure;

	private int symbolEntrySize;
	private long symbolOffset;

	private long hashOffset, gnuHashOffset;

	private long versionsOffset, versionDefinitionsOffset;
	private int numVersionDefinitions;
	private long versionNeedsOffset;
	private int numVersionNeeds;

	private long relOffset;
	private int relSize, relEntrySize;

    private long pltRelOffset;
    private int pltRelSize;

    private long androidRelOffset, androidRelAOffset;
    private int androidRelSize, androidRelASize;

    private long relrOffset;
    private int relrSize;

    private MemoizedObject<ElfRelocation>[] rel, pltRel;
    private MemoizedObject<AndroidRelocation> androidRelocation;
    private MemoizedObject<ElfRelativeRelocations> relativeRelocations;

	ElfDynamicStructure(final ElfFile elfFile, final ElfParser parser, long offset, int size) throws IOException {
		parser.seek(offset);
		int numEntries = size / (parser.elfFile.objectSize == ElfFile.CLASS_32 ? 8 : 16);

		List<Integer> dtNeededList = new ArrayList<>();
		// Except for the DT_NULL element at the end of the array, and the relative order of DT_NEEDED elements, entries
		// may appear in any order. So important to use lazy evaluation to only evaluating e.g. DT_STRTAB after the
		// necessary DT_STRSZ is read.
		int soName = -1;
		int init = 0;
		
		// The size is missing in a library that has relocations of the PLT only: Elf64_Rela on arm64, Elf32_Rel on arm
		relEntrySize = elfFile.objectSize == ElfFile.CLASS_64 ? 24 : 8;

		loop: for (int i = 0; i < numEntries; i++) {
			long d_tag = parser.readIntOrLong();
			final long d_val_or_ptr = parser.readIntOrLong();
			switch ((int) d_tag) {
			case DT_NULL:
				// A DT_NULL element ends the array (may be following DT_NULL values, but no need to look at them).
				break loop;
			case DT_NEEDED:
				dtNeededList.add((int) d_val_or_ptr);
				break;
			case DT_STRTAB:
				dt_strtab_offset = d_val_or_ptr;
				break;
			case DT_STRSZ:
				if (d_val_or_ptr > Integer.MAX_VALUE) throw new ElfException("Too large DT_STRSZ: " + d_val_or_ptr);
				dt_strtab_size = (int) d_val_or_ptr;
				break;
			case DT_SONAME:
				soName = (int) d_val_or_ptr;
				break;
			case DT_INIT:
				init = (int) d_val_or_ptr;
				break;
			case DT_INIT_ARRAY:
				initArrayOffset = d_val_or_ptr;
				break;
			case DT_INIT_ARRAYSZ:
				initArraySize = (int) d_val_or_ptr;
				break;
			case DT_FLAGS_1:
				flags1 = (int) d_val_or_ptr;
				break;
			case DT_FINI:
				fini = d_val_or_ptr;
				break;
			case DT_FINI_ARRAY:
				finiArrayOffset = d_val_or_ptr;
				break;
			case DT_FINI_ARRAYSZ:
				finiArraySize = (int) d_val_or_ptr;
				break;
			case DT_PREINIT_ARRAY:
				preInitArrayOffset = d_val_or_ptr;
				break;
			case DT_PREINIT_ARRAYSZ:
				preInitArraySize = (int) d_val_or_ptr;
				break;
			case DT_SYMENT:
				symbolEntrySize = (int) d_val_or_ptr;
				break;
			case DT_SYMTAB:
				symbolOffset = d_val_or_ptr;
				break;
			case DT_HASH:
				hashOffset = d_val_or_ptr;
				break;
			case DT_GNU_HASH:
				gnuHashOffset = d_val_or_ptr;
				break;
			case DT_VERSYM:
				versionsOffset = d_val_or_ptr;
				break;
			case DT_VERDEF:
				versionDefinitionsOffset = d_val_or_ptr;
				break;
			case DT_VERDEFNUM:
				numVersionDefinitions = (int) d_val_or_ptr;
				break;
			case DT_VERNEED:
				versionNeedsOffset = d_val_or_ptr;
				break;
			case DT_VERNEEDNUM:
				numVersionNeeds = (int) d_val_or_ptr;
				break;
			case DT_RELA:
            case DT_REL:
                relOffset = d_val_or_ptr;
                break;
			case DT_RELASZ:
            case DT_RELSZ:
                relSize = (int) d_val_or_ptr;
                break;
			case DT_RELAENT:
            case DT_RELENT:
                relEntrySize = (int) d_val_or_ptr;
                break;
            case DT_PLTRELSZ:
                pltRelSize = (int) d_val_or_ptr;
                break;
            case DT_JMPREL:
                pltRelOffset = d_val_or_ptr;
                break;
			case DT_ANDROID_RELASZ:
				androidRelASize = (int) d_val_or_ptr;
				break;
			case DT_ANDROID_RELSZ:
				androidRelSize = (int) d_val_or_ptr;
				break;
			case DT_ANDROID_RELA:
				androidRelAOffset = d_val_or_ptr;
				break;
			case DT_ANDROID_REL:
				androidRelOffset = d_val_or_ptr;
				break;
			case DT_RELR:
			case DT_ANDROID_RELR:
				relrOffset = d_val_or_ptr;
				break;
			case DT_RELRSZ:
			case DT_ANDROID_RELRSZ:
				relrSize = (int) d_val_or_ptr;
				break;
			case SHT_ARM_EXIDX:
				log.debug("armExIdx=0x{}", Long.toHexString(d_val_or_ptr));
				break;
			case DT_RELRENT:
			case DT_ANDROID_RELRENT:
			case DT_RELACOUNT:
			case DT_RELCOUNT:
			case DT_AUXILIARY:
				break;
			default:
				boolean androidTag = (d_tag & 0x60000000) != 0;
				if (androidTag) {
					log.warn("Unsupported android tag: 0x{}", Long.toHexString(d_tag));
				}
				break;
			}
		}

		if (dt_strtab_size > 0) {
			dtStringTable = new MemoizedObject<ElfStringTable>() {
				@Override
				protected ElfStringTable computeValue() throws ElfException, IOException {
					return new ElfStringTable(parser, elfFile.virtualMemoryAddrToFileOffset(dt_strtab_offset), dt_strtab_size);
				}
			};
		}

		final MemoizedObject<HashTable> hashTable = hashTable(elfFile, parser);
		final MemoizedObject<ElfSymbolVersions> versions = versionsOffset == 0 || !elfFile.hasSymbolVersions() ? null : new MemoizedObject<ElfSymbolVersions>() {
			@Override
			protected ElfSymbolVersions computeValue() throws ElfException, IOException {
				ElfSymbolVersions versions = new ElfSymbolVersions(parser, elfFile.virtualMemoryAddrToFileOffset(versionsOffset), dtStringTable.getValue());
				if (numVersionDefinitions > 0) {
					versions.readDefinitions(elfFile.virtualMemoryAddrToFileOffset(versionDefinitionsOffset), numVersionDefinitions);
				}
				if (numVersionNeeds > 0) {
					versions.readNeeds(elfFile.virtualMemoryAddrToFileOffset(versionNeedsOffset), numVersionNeeds);
				}
				return versions;
			}
		};

		if (symbolOffset > 0) {
			symbolStructure = new MemoizedObject<ElfSymbolStructure>() {
				@Override
				protected ElfSymbolStructure computeValue() throws ElfException, IOException {
					return new ElfSymbolStructure(parser, elfFile.virtualMemoryAddrToFileOffset(symbolOffset), symbolEntrySize, dtStringTable, hashTable, versions);
				}
			};
		}

        if (relOffset > 0) {
            int num_entries = relSize / relEntrySize;
            rel = MemoizedObject.uncheckedArray(num_entries);
            final long fileOffset = elfFile.virtualMemoryAddrToFileOffset(relOffset);
            for (int i = 0; i < num_entries; i++) {
                final long relocationOffset = fileOffset + ((long) i * relEntrySize);
                rel[i] = new MemoizedObject<ElfRelocation>() {
                    @Override
                    public ElfRelocation computeValue() throws IOException {
                        SymbolLocator locator = symbolStructure == null ? new EmptySymbolLocator() : symbolStructure.getValue();
                        return new ElfRelocation(parser, relocationOffset, relEntrySize, locator);
                    }
                };
            }
        }

        if (pltRelOffset > 0) {
            int num_entries = pltRelSize / relEntrySize;
            pltRel = MemoizedObject.uncheckedArray(num_entries);
            final long fileOffset = elfFile.virtualMemoryAddrToFileOffset(pltRelOffset);
            for (int i = 0; i < num_entries; i++) {
                final long relocationOffset = fileOffset + ((long) i * relEntrySize);
                pltRel[i] = new MemoizedObject<ElfRelocation>() {
                    @Override
                    public ElfRelocation computeValue() throws IOException {
                        SymbolLocator locator = symbolStructure == null ? new EmptySymbolLocator() : symbolStructure.getValue();
                        return new ElfRelocation(parser, relocationOffset, relEntrySize, locator);
                    }
                };
            }
        }

		if (androidRelOffset > 0) {
			androidRelocation = new MemoizedObject<AndroidRelocation>() {
				@Override
				protected AndroidRelocation computeValue() throws ElfException, IOException {
					parser.seek(elfFile.virtualMemoryAddrToFileOffset(androidRelOffset));
					byte[] magic = new byte[4];
					parser.read(magic);
					if (androidRelSize >= 4 && "APS2".equals(new String(magic))) {
						ByteBuffer androidRelData = parser.readBuffer(androidRelSize - 4);
						SymbolLocator locator = symbolStructure == null ? new EmptySymbolLocator() : symbolStructure.getValue();
						return new AndroidRelocation(parser, locator, androidRelData, false);
					} else {
						throw new IllegalStateException("bad android relocation header.");
					}
				}
			};
		} else if (androidRelAOffset > 0) {
			androidRelocation = new MemoizedObject<AndroidRelocation>() {
				@Override
				protected AndroidRelocation computeValue() throws ElfException, IOException {
					parser.seek(elfFile.virtualMemoryAddrToFileOffset(androidRelAOffset));
					byte[] magic = new byte[4];
					parser.read(magic);
					if (androidRelASize >= 4 && "APS2".equals(new String(magic))) {
						ByteBuffer androidRelData = parser.readBuffer(androidRelASize - 4);
						SymbolLocator locator = symbolStructure == null ? new EmptySymbolLocator() : symbolStructure.getValue();
						return new AndroidRelocation(parser, locator, androidRelData, true);
					} else {
						throw new IllegalStateException("bad android relocation header.");
					}
				}
			};
		}

		if (relrOffset > 0) {
			relativeRelocations = new MemoizedObject<ElfRelativeRelocations>() {
				@Override
				protected ElfRelativeRelocations computeValue() throws ElfException, IOException {
					return new ElfRelativeRelocations(parser, elfFile.virtualMemoryAddrToFileOffset(relrOffset), relrSize);
				}
			};
		}

		if (initArraySize > 0) {
			initArray = new MemoizedObject<ElfInitArray>() {
				@Override
				protected ElfInitArray computeValue() throws ElfException, IOException {
					return new ElfInitArray(parser, elfFile.virtualMemoryAddrToFileOffset(initArrayOffset), initArraySize);
				}
			};
		}

		if (preInitArraySize > 0) {
			preInitArray = new MemoizedObject<ElfInitArray>() {
				@Override
				protected ElfInitArray computeValue() throws ElfException, IOException {
					return new ElfInitArray(parser, elfFile.virtualMemoryAddrToFileOffset(preInitArrayOffset), preInitArraySize);
				}
			};
		}

		dtNeeded = new int[dtNeededList.size()];
		for (int i = 0, len = dtNeeded.length; i < len; i++) {
			dtNeeded[i] = dtNeededList.get(i);
		}

		this.soName = soName;
		this.init = init;
	}

	/**
	 * @return the table of DT_HASH, or that of DT_GNU_HASH without one, null for neither
	 */
	private MemoizedObject<HashTable> hashTable(final ElfFile elfFile, final ElfParser parser) {
		if (hashOffset > 0) {
			return new MemoizedObject<HashTable>() {
				@Override
				protected HashTable computeValue() throws ElfException, IOException {
					return new ElfHashTable(parser, elfFile.virtualMemoryAddrToFileOffset(hashOffset), -1);
				}
			};
		}
		if (gnuHashOffset > 0) {
			return new MemoizedObject<HashTable>() {
				@Override
				protected HashTable computeValue() throws ElfException, IOException {
					return new ElfGnuHashTable(parser, elfFile.virtualMemoryAddrToFileOffset(gnuHashOffset));
				}
			};
		}
		return null;
	}

	public String getSOName(String fileName) throws IOException {
		ElfStringTable stringTable = dtStringTable == null ? null : dtStringTable.getValue();
		return soName == -1 || stringTable == null ? fileName : stringTable.get(soName);
	}

	public int getInit() {
		return init;
	}

	public List<String> getNeededLibraries() throws ElfException, IOException {
		List<String> result = new ArrayList<>();
		ElfStringTable stringTable = dtStringTable == null ? null : dtStringTable.getValue();
		if (stringTable == null) {
			return result;
		}
		for (int needed : dtNeeded) {
			result.add(stringTable.get(needed));
		}
		return result;
	}

	public long getInitArrayOffset() {
		return initArrayOffset;
	}

	public long getPreInitArrayOffset() {
		return preInitArrayOffset;
	}

	/** @return the offset of the function to call after those of the array, 0 without one */
	public long getFini() {
		return fini;
	}

	public long getFiniArrayOffset() {
		return finiArrayOffset;
	}

	public int getFiniArraySize() {
		return finiArraySize;
	}

	/** @return whether the linker marked it as a program, which older ones did not */
	public boolean isProgram() {
		return (flags1 & DF_1_PIE) != 0;
	}

	/** @return whether the library asks to stay when it is closed */
	public boolean isPermanent() {
		return (flags1 & (DF_1_NODELETE | DF_1_GLOBAL)) != 0;
	}

	public int getInitArraySize() {
		return initArraySize;
	}

	public int getPreInitArraySize() {
		return preInitArraySize;
	}

	public ElfInitArray getInitArray() throws IOException {
		return initArray == null ? null : initArray.getValue();
	}

	public ElfInitArray getPreInitArray() throws IOException {
		return preInitArray == null ? null : preInitArray.getValue();
	}

	public ElfSymbolStructure getSymbolStructure() throws IOException {
		return symbolStructure == null ? null : symbolStructure.getValue();
	}

	/**
	 * @return the relocations of DT_RELR, which come before those of {@link #getRelocations()}, null for none
	 */
	public ElfRelativeRelocations getRelativeRelocations() throws IOException {
		return relativeRelocations == null ? null : relativeRelocations.getValue();
	}

	public Collection<MemoizedObject<ElfRelocation>> getRelocations() throws IOException {
        List<MemoizedObject<ElfRelocation>> list = new ArrayList<>();
		if (androidRelocation != null) {
			for (MemoizedObject<ElfRelocation> elfRelocationMemoizedObject : androidRelocation.getValue()) {
				list.add(elfRelocationMemoizedObject);
			}
		}
        if (rel != null) {
            Collections.addAll(list, rel);
        }
        if (pltRel != null) {
            Collections.addAll(list, pltRel);
        }
        return list;
    }

	@Override
	public String toString() {
		return "ElfDynamicStructure[]";
	}
}
