/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.file.formats.apfs;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.*;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.RangeMappedByteProvider;
import ghidra.file.formats.ios.xattr.XattrConstants;
import ghidra.formats.gfilesystem.FSRL;
import ghidra.util.NumericUtilities;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * An APFS volume (apfs_superblock_t) and the file system records needed to list and extract
 * its files.
 */
public class APFSVolume {
	public static final long ROOT_DIR_INO_NUM = 2;

	public static final String XATTR_SYMLINK = "com.apple.fs.symlink";

	private static final int APFS_MAGIC = 0x42535041; // 'APSB'

	private static final long APFS_FS_UNENCRYPTED = 0x1;
	private static final long APFS_INCOMPAT_CASE_INSENSITIVE = 0x1;
	private static final long APFS_INCOMPAT_NORMALIZATION_INSENSITIVE = 0x8;
	private static final long APFS_INCOMPAT_SEALED_VOLUME = 0x20;

	private static final long OBJ_ID_MASK = 0x0fffffffffffffffL;
	private static final int OBJ_TYPE_SHIFT = 60;
	private static final int APFS_TYPE_INODE = 3;
	private static final int APFS_TYPE_XATTR = 4;
	private static final int APFS_TYPE_FILE_EXTENT = 8;
	private static final int APFS_TYPE_DIR_REC = 9;

	private static final long J_FILE_EXTENT_LEN_MASK = 0x00ffffffffffffffL;
	private static final int J_DREC_LEN_MASK = 0x3ff;

	private static final int XATTR_DATA_STREAM = 0x1;
	private static final int XATTR_DATA_EMBEDDED = 0x2;

	private static final Set<String> INTERESTING_XATTRS = Set.of(XATTR_SYMLINK,
		XattrConstants.DECMPFS_XATTR_NAME, XattrConstants.RESOURCE_XATTR_NAME);

	/**
	 * A directory entry.
	 *
	 * @param name file name
	 * @param fileId inode id of the file
	 */
	public record DirRecord(String name, long fileId) {}

	/**
	 * A range of a data stream.
	 *
	 * @param logicalAddr offset in the data stream
	 * @param length number of bytes
	 * @param physBlock starting physical block, or 0 if sparse
	 */
	public record Extent(long logicalAddr, long length, long physBlock) {}

	/**
	 * An extended attribute.
	 *
	 * @param name name of attribute
	 * @param embeddedData data of the attribute, if stored in the record, otherwise null
	 * @param dstreamId id of the data stream holding the attribute's data, if not embedded
	 * @param dstreamSize size of the data stream
	 */
	public record Xattr(String name, byte[] embeddedData, long dstreamId, long dstreamSize) {}

	private final APFSContainer container;
	private final int volumeIndex;
	private String name;
	private String uuid;
	private int role;
	private long fsFlags;
	private long incompatFeatures;
	private long numFiles;
	private long numDirectories;
	private long numSymlinks;
	private long lastModTime;
	private String formattedBy;

	private long omapOid;
	private long rootTreeOid;
	private int rootTreeType;
	private long fextTreeOid;
	private int fextTreeType;

	private Map<Long, APFSInode> inodes = new HashMap<>();
	private Map<Long, List<DirRecord>> dirRecords = new HashMap<>();
	private Map<Long, List<Extent>> extents = new HashMap<>();
	private Map<Long, Map<String, Xattr>> xattrs = new HashMap<>();

	/**
	 * Reads the volume superblock.
	 *
	 * @param container {@link APFSContainer}
	 * @param volumeIndex index of the volume in the container
	 * @param volumeOid virtual object id of the volume superblock
	 * @throws IOException if error reading or bad data
	 */
	public APFSVolume(APFSContainer container, int volumeIndex, long volumeOid)
			throws IOException {
		this.container = container;
		this.volumeIndex = volumeIndex;

		long addr = container.getObjectMap().lookup(volumeOid);
		if (addr <= 0) {
			throw new IOException("Unable to locate APFS volume 0x%x".formatted(volumeOid));
		}
		ByteBuffer sb = container.readBlock(addr);
		if (sb.getInt(32) != APFS_MAGIC) {
			throw new IOException("Bad APFS volume superblock magic at block " + addr);
		}
		incompatFeatures = sb.getLong(56);
		rootTreeType = sb.getInt(116);
		omapOid = sb.getLong(128);
		rootTreeOid = sb.getLong(136);
		numFiles = sb.getLong(184);
		numDirectories = sb.getLong(192);
		numSymlinks = sb.getLong(200);
		byte[] uuidBytes = new byte[16];
		sb.get(240, uuidBytes);
		uuid = NumericUtilities.convertBytesToString(uuidBytes);
		lastModTime = sb.getLong(256);
		fsFlags = sb.getLong(264);
		formattedBy = APFSInode.readCString(sb, 272, 32);
		name = APFSInode.readCString(sb, 704, 256);
		role = Short.toUnsignedInt(sb.getShort(964));
		fextTreeOid = sb.getLong(1032);
		fextTreeType = sb.getInt(1040);
	}

	/**
	 * Reads all the file system records of the volume.
	 *
	 * @param monitor {@link TaskMonitor}
	 * @throws IOException if error reading or bad data
	 * @throws CancelledException if cancelled
	 */
	public void load(TaskMonitor monitor) throws IOException, CancelledException {
		if (isEncrypted()) {
			throw new IOException("APFS volume '%s' is encrypted".formatted(name));
		}
		monitor.setMessage("Reading APFS volume %s object map".formatted(name));
		APFSObjectMap omap =
			new APFSObjectMap(container, omapOid, container.getXid(), monitor);

		monitor.setMessage("Reading APFS volume %s file system records".formatted(name));
		if (!visitTree(rootTreeOid, rootTreeType, omap, this::visitFsRecord, monitor)) {
			throw new IOException("Unable to locate file system tree of volume " + name);
		}

		if ((incompatFeatures & APFS_INCOMPAT_SEALED_VOLUME) != 0 && fextTreeOid != 0) {
			// sealed volumes store file extents in a separate tree
			visitTree(fextTreeOid, fextTreeType, omap, this::visitFextRecord, monitor);
		}
		for (List<Extent> list : extents.values()) {
			list.sort(Comparator.comparingLong(Extent::logicalAddr));
		}
	}

	/**
	 * Visits all records of a tree.  If the tree's object type is physical, the tree's root
	 * and child node ids are physical block addresses, otherwise they are virtual object ids
	 * that are resolved using the volume's object map.
	 */
	private boolean visitTree(long treeOid, int treeType, APFSObjectMap omap,
			APFSBTree.RecordVisitor visitor, TaskMonitor monitor)
			throws IOException, CancelledException {
		boolean isPhysical = (treeType & APFSContainer.OBJ_PHYSICAL) != 0;
		long rootAddr = isPhysical ? treeOid : omap.lookup(treeOid);
		if (rootAddr <= 0) {
			return false;
		}
		APFSBTree.visitAll(container, rootAddr, treeOid, isPhysical ? null : omap::lookup,
			visitor, monitor);
		return true;
	}

	private void visitFsRecord(ByteBuffer key, ByteBuffer val) throws IOException {
		long objIdAndType = key.getLong(0);
		long objId = objIdAndType & OBJ_ID_MASK;
		int type = (int) (objIdAndType >>> OBJ_TYPE_SHIFT);
		switch (type) {
			case APFS_TYPE_INODE:
				inodes.put(objId, new APFSInode(objId, val));
				break;
			case APFS_TYPE_DIR_REC:
				DirRecord drec = readDirRecord(key, val);
				dirRecords.computeIfAbsent(objId, k -> new ArrayList<>()).add(drec);
				break;
			case APFS_TYPE_FILE_EXTENT:
				addExtent(objId, key, val);
				break;
			case APFS_TYPE_XATTR:
				readXattr(objId, key, val);
				break;
			default:
				// ignore
		}
	}

	private void visitFextRecord(ByteBuffer key, ByteBuffer val) {
		addExtent(key.getLong(0), key, val);
	}

	/**
	 * Adds a file extent record (j_file_extent_key_t / j_file_extent_val_t, or the sealed volume
	 * fext_tree_key_t / fext_tree_val_t, which share the same layout for the needed fields).
	 */
	private void addExtent(long dstreamId, ByteBuffer key, ByteBuffer val) {
		long logicalAddr = key.getLong(8);
		long len = val.getLong(0) & J_FILE_EXTENT_LEN_MASK;
		long physBlock = val.getLong(8);
		extents.computeIfAbsent(dstreamId, k -> new ArrayList<>())
				.add(new Extent(logicalAddr, len, physBlock));
	}

	private DirRecord readDirRecord(ByteBuffer key, ByteBuffer val) throws IOException {
		int keyLen = key.limit();
		String filename;
		// The hashed key (j_drec_hashed_key_t) is used on normalization-insensitive volumes,
		// but double check the length of the key to determine the layout.
		int hashedNameLen = keyLen >= 12 ? key.getInt(8) & J_DREC_LEN_MASK : -1;
		int plainNameLen = keyLen >= 10 ? Short.toUnsignedInt(key.getShort(8)) : -1;
		boolean hashedFlag = (incompatFeatures &
			(APFS_INCOMPAT_CASE_INSENSITIVE | APFS_INCOMPAT_NORMALIZATION_INSENSITIVE)) != 0;
		boolean hashedFits = hashedNameLen >= 0 && 12 + hashedNameLen == keyLen;
		boolean plainFits = plainNameLen >= 0 && 10 + plainNameLen == keyLen;
		if (hashedFits && (hashedFlag || !plainFits)) {
			filename = APFSInode.readCString(key, 12, hashedNameLen);
		}
		else if (plainFits) {
			filename = APFSInode.readCString(key, 10, plainNameLen);
		}
		else {
			throw new IOException("Bad directory record key");
		}
		return new DirRecord(filename, val.getLong(0));
	}

	private void readXattr(long objId, ByteBuffer key, ByteBuffer val) {
		int nameLen = Short.toUnsignedInt(key.getShort(8));
		if (10 + nameLen > key.limit()) {
			return;
		}
		String xattrName = APFSInode.readCString(key, 10, nameLen);
		if (!INTERESTING_XATTRS.contains(xattrName)) {
			return;
		}
		int flags = Short.toUnsignedInt(val.getShort(0));
		int dataLen = Short.toUnsignedInt(val.getShort(2));
		if (4 + dataLen > val.limit()) {
			return;
		}
		Xattr xattr = null;
		if ((flags & XATTR_DATA_EMBEDDED) != 0) {
			byte[] data = new byte[dataLen];
			val.get(4, data);
			xattr = new Xattr(xattrName, data, 0, 0);
		}
		else if ((flags & XATTR_DATA_STREAM) != 0 && dataLen >= 16) {
			long xattrObjId = val.getLong(4);
			long size = val.getLong(12);
			xattr = new Xattr(xattrName, null, xattrObjId, size);
		}
		if (xattr != null) {
			xattrs.computeIfAbsent(objId, k -> new HashMap<>()).put(xattrName, xattr);
		}
	}

	/**
	 * {@return a new {@link ByteProvider} that reads the bytes of the specified data stream}
	 *
	 * @param dstreamId id of the data stream
	 * @param size logical size of the data stream
	 * @param fsrl {@link FSRL} to assign to the new provider
	 * @throws IOException if error
	 */
	public ByteProvider getDataStreamProvider(long dstreamId, long size, FSRL fsrl)
			throws IOException {
		RangeMappedByteProvider result =
			new RangeMappedByteProvider(container.getProvider(), fsrl);
		try {
			addDataStreamRanges(result, dstreamId, size);
			return result;
		}
		catch (IOException e) {
			result.close();
			throw e;
		}
	}

	private void addDataStreamRanges(RangeMappedByteProvider result, long dstreamId, long size)
			throws IOException {
		ByteProvider provider = container.getProvider();
		long blockSize = container.getBlockSize();
		for (Extent extent : extents.getOrDefault(dstreamId, List.of())) {
			long current = result.length();
			if (current >= size) {
				break;
			}
			if (extent.logicalAddr() < current) {
				throw new IOException("Overlapping file extents in data stream " + dstreamId);
			}
			if (extent.logicalAddr() > current) {
				result.addSparseRange(Math.min(extent.logicalAddr(), size) - current);
				current = result.length();
				if (current >= size) {
					break;
				}
			}
			long len = Math.min(extent.length(), size - current);
			if (extent.physBlock() == 0) {
				result.addSparseRange(len);
			}
			else {
				long physOfs = extent.physBlock() * blockSize;
				if (physOfs < 0 || physOfs + len > provider.length()) {
					throw new IOException(
						"File extent out of range in data stream " + dstreamId);
				}
				result.addRange(physOfs, len);
			}
		}
		if (result.length() < size) {
			result.addSparseRange(size - result.length());
		}
	}

	/**
	 * {@return the bytes of an extended attribute}
	 *
	 * @param xattr {@link Xattr}
	 * @throws IOException if error reading
	 */
	public byte[] getXattrBytes(Xattr xattr) throws IOException {
		if (xattr.embeddedData() != null) {
			return xattr.embeddedData();
		}
		if (xattr.dstreamSize() > Integer.MAX_VALUE) {
			throw new IOException("Extended attribute too large: " + xattr.name());
		}
		try (ByteProvider bp = getDataStreamProvider(xattr.dstreamId(), xattr.dstreamSize(),
			null)) {
			return bp.readBytes(0, bp.length());
		}
	}

	/**
	 * {@return the target path of a symlink inode, or null if not present}
	 *
	 * @param inode {@link APFSInode}
	 * @throws IOException if error reading
	 */
	public String getSymlinkTarget(APFSInode inode) throws IOException {
		Xattr xattr = getXattr(inode.getId(), XATTR_SYMLINK);
		if (xattr == null) {
			return null;
		}
		byte[] bytes = getXattrBytes(xattr);
		return APFSInode.readCString(ByteBuffer.wrap(bytes), 0, bytes.length);
	}

	/**
	 * {@return the specified extended attribute of an object, or null if not present}
	 *
	 * @param objId id of inode
	 * @param xattrName name of attribute (only symlink, decmpfs and resource fork attributes
	 * are retained)
	 */
	public Xattr getXattr(long objId, String xattrName) {
		Map<String, Xattr> map = xattrs.get(objId);
		return map != null ? map.get(xattrName) : null;
	}

	/**
	 * {@return the specified inode, or null if not found}  Only available until
	 * {@link #clearIndexOnlyRecords()} is called.
	 *
	 * @param id inode id
	 */
	public APFSInode getInode(long id) {
		return inodes.get(id);
	}

	/**
	 * {@return the entries of the specified directory, or an empty list}  Only available until
	 * {@link #clearIndexOnlyRecords()} is called.
	 *
	 * @param parentId inode id of the directory
	 */
	public List<DirRecord> getDirRecords(long parentId) {
		return dirRecords.getOrDefault(parentId, List.of());
	}

	/**
	 * {@return the index of this volume in its container}
	 */
	public int getVolumeIndex() {
		return volumeIndex;
	}

	/**
	 * {@return the name of the volume}
	 */
	public String getName() {
		return name;
	}

	/**
	 * {@return the uuid of the volume, as a hex string}
	 */
	public String getUuid() {
		return uuid;
	}

	/**
	 * {@return the role of the volume (system, data, preboot, etc), or 0 if none}
	 */
	public int getRole() {
		return role;
	}

	/**
	 * {@return true if the volume is encrypted}
	 */
	public boolean isEncrypted() {
		return (fsFlags & APFS_FS_UNENCRYPTED) == 0;
	}

	/**
	 * {@return true if file names in the volume are case insensitive}
	 */
	public boolean isCaseInsensitive() {
		return (incompatFeatures & APFS_INCOMPAT_CASE_INSENSITIVE) != 0;
	}

	/**
	 * {@return true if the volume is a sealed (signed, read-only) system volume}
	 */
	public boolean isSealed() {
		return (incompatFeatures & APFS_INCOMPAT_SEALED_VOLUME) != 0;
	}

	/**
	 * {@return the number of regular files in the volume}
	 */
	public long getNumFiles() {
		return numFiles;
	}

	/**
	 * {@return the number of directories in the volume}
	 */
	public long getNumDirectories() {
		return numDirectories;
	}

	/**
	 * {@return the number of symbolic links in the volume}
	 */
	public long getNumSymlinks() {
		return numSymlinks;
	}

	/**
	 * {@return the time the volume was last modified}
	 */
	public Date getLastModifiedDate() {
		return APFSInode.toDate(lastModTime);
	}

	/**
	 * {@return the name and version of the software that created the volume}
	 */
	public String getFormattedBy() {
		return formattedBy;
	}

	/**
	 * Releases the records that are only needed while building the file system index
	 * (directory records and the inode lookup table).  Data stream extents and extended
	 * attributes are retained.
	 */
	public void clearIndexOnlyRecords() {
		inodes.clear();
		dirRecords.clear();
	}

	/**
	 * Releases the records read by {@link #load(TaskMonitor)}.
	 */
	public void clear() {
		clearIndexOnlyRecords();
		extents.clear();
		xattrs.clear();
	}
}
