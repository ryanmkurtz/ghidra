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
import java.util.HashMap;
import java.util.Map;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * An APFS object map (omap_phys_t), which maps virtual object ids to physical block addresses.
 * <p>
 * The entire map is read into memory, keeping only the newest version of each object
 * that is not newer than the requested transaction id.
 */
public class APFSObjectMap {
	private static final int OMAP_VAL_DELETED = 0x1;
	private static final int OMAP_VAL_ENCRYPTED = 0x4;

	private record OMapEntry(long xid, int flags, long paddr) {}

	private final Map<Long, OMapEntry> entries = new HashMap<>();

	/**
	 * Reads an object map.
	 *
	 * @param container {@link APFSContainer}
	 * @param omapAddr physical block address of the omap_phys_t object
	 * @param maxXid newest transaction id to consider
	 * @param monitor {@link TaskMonitor}
	 * @throws IOException if error reading
	 * @throws CancelledException if cancelled
	 */
	public APFSObjectMap(APFSContainer container, long omapAddr, long maxXid, TaskMonitor monitor)
			throws IOException, CancelledException {
		ByteBuffer omap = container.readBlock(omapAddr);
		int type = omap.getInt(24) & APFSContainer.OBJECT_TYPE_MASK;
		if (type != APFSContainer.OBJECT_TYPE_OMAP) {
			throw new IOException("Bad object map type 0x%x at block %d".formatted(type, omapAddr));
		}
		long treeAddr = omap.getLong(48);
		APFSBTree.visitAll(container, treeAddr, treeAddr, null, (key, val) -> {
			long oid = key.getLong(0);
			long xid = key.getLong(8);
			int flags = val.getInt(0);
			long paddr = val.getLong(8);
			if (Long.compareUnsigned(xid, maxXid) > 0) {
				return;
			}
			OMapEntry prev = entries.get(oid);
			if (prev == null || Long.compareUnsigned(prev.xid, xid) < 0) {
				entries.put(oid, new OMapEntry(xid, flags, paddr));
			}
		}, monitor);
	}

	/**
	 * {@return the physical block address of the specified virtual object, or -1 if not found}
	 *
	 * @param oid virtual object id
	 */
	public long lookup(long oid) {
		OMapEntry entry = entries.get(oid);
		if (entry == null || (entry.flags & (OMAP_VAL_DELETED | OMAP_VAL_ENCRYPTED)) != 0) {
			return -1;
		}
		return entry.paddr;
	}
}
