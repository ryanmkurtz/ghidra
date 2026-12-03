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
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.util.bin.ByteProvider;
import ghidra.util.NumericUtilities;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * An APFS container (nx_superblock_t), which holds one or more {@link APFSVolume volumes}.
 *
 * @see <a href="https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf">Apple File System Reference</a>
 */
public class APFSContainer {
	public static final int NX_MAGIC = 0x4253584e; // 'NXSB'
	public static final int NX_MAGIC_OFFSET = 32;

	public static final int OBJECT_TYPE_MASK = 0x0000ffff;
	public static final int OBJECT_TYPE_NX_SUPERBLOCK = 0x1;
	public static final int OBJECT_TYPE_OMAP = 0xb;
	public static final int OBJ_PHYSICAL = 0x40000000;

	private static final int MIN_BLOCK_SIZE = 4096;
	private static final int MAX_BLOCK_SIZE = 65536;
	private static final int NX_MAX_FILE_SYSTEMS = 100;
	private static final int NX_FS_OID_OFFSET = 184;

	/**
	 * {@return true if the specified provider starts with an APFS container superblock}
	 *
	 * @param provider {@link ByteProvider}
	 */
	public static boolean isContainer(ByteProvider provider) {
		return isContainer(provider, 0);
	}

	/**
	 * {@return true if the specified provider has an APFS container superblock at the specified
	 * offset}
	 *
	 * @param provider {@link ByteProvider}
	 * @param offset offset of the container
	 */
	public static boolean isContainer(ByteProvider provider, long offset) {
		try {
			if (provider.length() < offset + MIN_BLOCK_SIZE) {
				return false;
			}
			byte[] bytes = provider.readBytes(offset + NX_MAGIC_OFFSET, 8);
			ByteBuffer bb = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
			int blockSize = bb.getInt(4);
			return bb.getInt(0) == NX_MAGIC && isValidBlockSize(blockSize);
		}
		catch (IOException e) {
			return false;
		}
	}

	private static boolean isValidBlockSize(int blockSize) {
		return blockSize >= MIN_BLOCK_SIZE && blockSize <= MAX_BLOCK_SIZE &&
			Integer.bitCount(blockSize) == 1;
	}

	private final ByteProvider provider;
	private int blockSize;
	private long blockCount;
	private long xid;
	private String uuid;
	private APFSObjectMap omap;
	private List<Long> volumeOids = new ArrayList<>();

	/**
	 * Creates a container instance for the specified provider.  Call {@link #mount(TaskMonitor)}
	 * before using.
	 *
	 * @param provider {@link ByteProvider} containing the bytes of the container, not owned
	 * by this instance
	 */
	public APFSContainer(ByteProvider provider) {
		this.provider = provider;
	}

	/**
	 * Reads the newest valid container superblock and the container's object map.
	 *
	 * @param monitor {@link TaskMonitor}
	 * @throws IOException if error or bad data
	 * @throws CancelledException if cancelled
	 */
	public void mount(TaskMonitor monitor) throws IOException, CancelledException {
		if (!isContainer(provider)) {
			throw new IOException("Not an APFS container");
		}
		blockSize = ByteBuffer.wrap(provider.readBytes(NX_MAGIC_OFFSET + 4, 4))
				.order(ByteOrder.LITTLE_ENDIAN)
				.getInt();

		ByteBuffer sb = findNewestSuperblock(readBlock(0));

		blockCount = sb.getLong(40);
		byte[] uuidBytes = new byte[16];
		sb.get(72, uuidBytes);
		uuid = NumericUtilities.convertBytesToString(uuidBytes);
		xid = sb.getLong(16);
		long omapOid = sb.getLong(160);
		int maxFileSystems = Math.min(sb.getInt(180), NX_MAX_FILE_SYSTEMS);

		monitor.setMessage("Reading APFS container object map");
		omap = new APFSObjectMap(this, omapOid, xid, monitor);

		for (int i = 0; i < maxFileSystems; i++) {
			long fsOid = sb.getLong(NX_FS_OID_OFFSET + i * 8);
			if (fsOid != 0) {
				volumeOids.add(fsOid);
			}
		}
	}

	/**
	 * {@return the superblock in the checkpoint descriptor area with the highest transaction id
	 * and a valid checksum}  Falls back to the block zero copy of the superblock.
	 *
	 * @param block0 the copy of the superblock found in block 0
	 */
	private ByteBuffer findNewestSuperblock(ByteBuffer block0) {
		ByteBuffer best = block0;
		long bestXid = block0.getLong(16);
		int descBlocks = block0.getInt(104);
		long descBase = block0.getLong(112);
		if ((descBlocks & 0x80000000) != 0 || descBlocks <= 0 || descBlocks > 100_000) {
			// checkpoint descriptor area is not contiguous (or bad), just use block 0
			return best;
		}
		for (int i = 0; i < descBlocks; i++) {
			try {
				ByteBuffer block = readBlock(descBase + i);
				int type = block.getInt(24) & OBJECT_TYPE_MASK;
				if (type != OBJECT_TYPE_NX_SUPERBLOCK ||
					block.getInt(NX_MAGIC_OFFSET) != NX_MAGIC || !isChecksumValid(block)) {
					continue;
				}
				long blockXid = block.getLong(16);
				if (Long.compareUnsigned(blockXid, bestXid) > 0) {
					best = block;
					bestXid = blockXid;
				}
			}
			catch (IOException e) {
				// skip
			}
		}
		return best;
	}

	/**
	 * {@return true if the fletcher-64 checksum stored in the object header of a block matches}
	 *
	 * @param block {@link ByteBuffer} containing an object
	 */
	private static boolean isChecksumValid(ByteBuffer block) {
		long modValue = 0xffffffffL;
		long sum1 = 0;
		long sum2 = 0;
		for (int i = 8; i + 4 <= block.capacity(); i += 4) {
			sum1 = (sum1 + Integer.toUnsignedLong(block.getInt(i))) % modValue;
			sum2 = (sum2 + sum1) % modValue;
		}
		long cksumLow = modValue - ((sum1 + sum2) % modValue);
		long cksumHigh = modValue - ((sum1 + cksumLow) % modValue);
		long cksum = (cksumHigh << 32) | cksumLow;
		return cksum == block.getLong(0);
	}

	/**
	 * {@return a little endian {@link ByteBuffer} containing the bytes of the specified block}
	 *
	 * @param paddr physical block number
	 * @throws IOException if error reading or block is out of range
	 */
	public ByteBuffer readBlock(long paddr) throws IOException {
		long offset = paddr * blockSize;
		if (paddr < 0 || offset < 0 || offset + blockSize > provider.length()) {
			throw new IOException("Block out of range: " + paddr);
		}
		return ByteBuffer.wrap(provider.readBytes(offset, blockSize))
				.order(ByteOrder.LITTLE_ENDIAN);
	}

	/**
	 * {@return the byte provider of the container}
	 */
	public ByteProvider getProvider() {
		return provider;
	}

	/**
	 * {@return block size of the container}
	 */
	public int getBlockSize() {
		return blockSize;
	}

	/**
	 * {@return number of blocks in the container}
	 */
	public long getBlockCount() {
		return blockCount;
	}

	/**
	 * {@return transaction id of the superblock being used}
	 */
	public long getXid() {
		return xid;
	}

	/**
	 * {@return uuid of the container, as a hex string}
	 */
	public String getUuid() {
		return uuid;
	}

	/**
	 * {@return the container's object map}
	 */
	public APFSObjectMap getObjectMap() {
		return omap;
	}

	/**
	 * {@return list of the virtual object ids of the container's volumes}
	 */
	public List<Long> getVolumeOids() {
		return volumeOids;
	}
}
