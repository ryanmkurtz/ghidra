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

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Date;

/**
 * An APFS inode record (j_inode_val_t).
 */
public class APFSInode {
	private static final int S_IFMT = 0170000;
	private static final int S_IFDIR = 0040000;
	private static final int S_IFREG = 0100000;
	private static final int S_IFLNK = 0120000;

	private static final int UF_COMPRESSED = 0x20;

	private static final int INODE_VAL_FIXED_SIZE = 92;
	private static final int INO_EXT_TYPE_DSTREAM = 8;

	private final long id;
	private final long parentId;
	private final long privateId;
	private final long createTime;
	private final long modTime;
	private final long changeTime;
	private final long accessTime;
	private final int nchildrenOrNlink;
	private final int bsdFlags;
	private final int owner;
	private final int group;
	private final int mode;
	private final long uncompressedSize;
	private long dstreamSize = -1;
	private long dstreamAllocedSize = -1;

	/**
	 * Parses an inode record.
	 *
	 * @param id object id of the inode (from the record's key)
	 * @param val little endian {@link ByteBuffer} containing the j_inode_val_t
	 */
	public APFSInode(long id, ByteBuffer val) {
		this.id = id;
		this.parentId = val.getLong(0);
		this.privateId = val.getLong(8);
		this.createTime = val.getLong(16);
		this.modTime = val.getLong(24);
		this.changeTime = val.getLong(32);
		this.accessTime = val.getLong(40);
		this.nchildrenOrNlink = val.getInt(56);
		this.bsdFlags = val.getInt(68);
		this.owner = val.getInt(72);
		this.group = val.getInt(76);
		this.mode = Short.toUnsignedInt(val.getShort(80));
		this.uncompressedSize = val.getLong(84);
		if (val.limit() > INODE_VAL_FIXED_SIZE + 4) {
			readXFields(val, INODE_VAL_FIXED_SIZE);
		}
	}

	private void readXFields(ByteBuffer val, int blobOfs) {
		int numExts = Short.toUnsignedInt(val.getShort(blobOfs));
		int dataOfs = blobOfs + 4 + numExts * 4;
		for (int i = 0; i < numExts; i++) {
			int fieldOfs = blobOfs + 4 + i * 4;
			if (fieldOfs + 4 > val.limit()) {
				return;
			}
			int xType = Byte.toUnsignedInt(val.get(fieldOfs));
			int xSize = Short.toUnsignedInt(val.getShort(fieldOfs + 2));
			if (dataOfs + xSize > val.limit()) {
				return;
			}
			if (xType == INO_EXT_TYPE_DSTREAM && xSize >= 16) {
				dstreamSize = val.getLong(dataOfs);
				dstreamAllocedSize = val.getLong(dataOfs + 8);
			}
			dataOfs += (xSize + 7) & ~7;
		}
	}

	static String readCString(ByteBuffer bb, int ofs, int maxLen) {
		int len = 0;
		while (len < maxLen && bb.get(ofs + len) != 0) {
			len++;
		}
		byte[] bytes = new byte[len];
		bb.get(ofs, bytes);
		return new String(bytes, StandardCharsets.UTF_8);
	}

	/**
	 * {@return the object id (inode number) of the inode}
	 */
	public long getId() {
		return id;
	}

	/**
	 * {@return the inode id of the parent directory}
	 */
	public long getParentId() {
		return parentId;
	}

	/**
	 * {@return the id of the data stream that holds the file's contents}
	 */
	public long getPrivateId() {
		return privateId;
	}

	/**
	 * {@return the creation time of the inode}
	 */
	public Date getCreateDate() {
		return toDate(createTime);
	}

	/**
	 * {@return the time the inode's contents were last modified}
	 */
	public Date getModifiedDate() {
		return toDate(modTime);
	}

	/**
	 * {@return the time the inode's attributes were last changed}
	 */
	public Date getChangeDate() {
		return toDate(changeTime);
	}

	/**
	 * {@return the time the inode was last accessed}
	 */
	public Date getAccessDate() {
		return toDate(accessTime);
	}

	/**
	 * {@return number of children (for directories) or number of hard links (for files)}
	 */
	public int getNChildrenOrNLink() {
		return nchildrenOrNlink;
	}

	/**
	 * {@return the BSD flags of the inode (see UF_xxx constants)}
	 */
	public int getBsdFlags() {
		return bsdFlags;
	}

	/**
	 * {@return the user id of the inode's owner}
	 */
	public int getOwner() {
		return owner;
	}

	/**
	 * {@return the group id of the inode}
	 */
	public int getGroup() {
		return group;
	}

	/**
	 * {@return the file type and permission bits of the inode (see S_IFxxx constants)}
	 */
	public int getMode() {
		return mode;
	}

	/**
	 * {@return the uncompressed size of the file, as recorded in the inode (not always set)}
	 */
	public long getUncompressedSize() {
		return uncompressedSize;
	}

	/**
	 * {@return true if the inode has a data stream}
	 */
	public boolean hasDataStream() {
		return dstreamSize >= 0;
	}

	/**
	 * {@return the logical size of the inode's data stream, or 0 if no data stream}
	 */
	public long getDataStreamSize() {
		return Math.max(dstreamSize, 0);
	}

	/**
	 * {@return the number of bytes allocated to the inode's data stream}
	 */
	public long getDataStreamAllocedSize() {
		return Math.max(dstreamAllocedSize, 0);
	}

	/**
	 * {@return true if the inode is a directory}
	 */
	public boolean isDir() {
		return (mode & S_IFMT) == S_IFDIR;
	}

	/**
	 * {@return true if the inode is a regular file}
	 */
	public boolean isFile() {
		return (mode & S_IFMT) == S_IFREG;
	}

	/**
	 * {@return true if the inode is a symbolic link}
	 */
	public boolean isSymLink() {
		return (mode & S_IFMT) == S_IFLNK;
	}

	/**
	 * {@return true if the inode's contents are stored compressed (decmpfs)}
	 */
	public boolean isCompressed() {
		return (bsdFlags & UF_COMPRESSED) != 0;
	}

	static Date toDate(long nanos) {
		return new Date(nanos / 1_000_000);
	}
}
