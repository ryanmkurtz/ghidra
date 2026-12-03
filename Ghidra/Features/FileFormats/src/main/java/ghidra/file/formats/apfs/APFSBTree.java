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
import java.util.function.LongUnaryOperator;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Walks all the leaf key/value records of an APFS B-tree (btree_node_phys_t).
 */
public class APFSBTree {
	private static final int BTNODE_ROOT = 0x1;
	private static final int BTNODE_LEAF = 0x2;
	private static final int BTNODE_FIXED_KV_SIZE = 0x4;

	private static final int BTREE_PHYSICAL = 0x10;
	private static final int BTREE_HASHED = 0x80;

	private static final int BTREE_NODE_HEADER_SIZE = 56; // obj_phys_t + node fields
	private static final int BTREE_INFO_SIZE = 40;
	private static final int OID_SIZE = 8;
	private static final int NO_VALUE_OFFSET = 0xffff;
	private static final int MAX_DEPTH = 64;

	/**
	 * Callback for each leaf record found in the tree.
	 */
	public interface RecordVisitor {
		/**
		 * Called for each leaf record.
		 *
		 * @param key {@link ByteBuffer} (little endian) positioned at the start of the key,
		 * with a limit at the end of the key
		 * @param value {@link ByteBuffer} (little endian) positioned at the start of the value,
		 * with a limit at the end of the value
		 * @throws IOException if error
		 */
		void visit(ByteBuffer key, ByteBuffer value) throws IOException;
	}

	/**
	 * Visits every leaf record in the tree.
	 *
	 * @param container {@link APFSContainer} to read nodes from
	 * @param rootAddr physical block address of the root node
	 * @param rootOid object id of the root node (same as rootAddr if a physical tree)
	 * @param virtualResolver maps virtual object ids to physical block addresses, used when the
	 * tree is not a physical tree.  May be null if the tree is known to be physical.
	 * @param visitor {@link RecordVisitor} callback
	 * @param monitor {@link TaskMonitor}
	 * @throws IOException if error reading or bad data
	 * @throws CancelledException if cancelled
	 */
	public static void visitAll(APFSContainer container, long rootAddr, long rootOid,
			LongUnaryOperator virtualResolver, RecordVisitor visitor, TaskMonitor monitor)
			throws IOException, CancelledException {
		ByteBuffer root = container.readBlock(rootAddr);
		int rootFlags = Short.toUnsignedInt(root.getShort(32));
		if ((rootFlags & BTNODE_ROOT) == 0) {
			throw new IOException("B-tree root node missing root flag at block " + rootAddr);
		}
		int infoOfs = root.capacity() - BTREE_INFO_SIZE;
		int btFlags = root.getInt(infoOfs);
		int fixedKeySize = root.getInt(infoOfs + 8);
		int fixedValSize = root.getInt(infoOfs + 12);

		LongUnaryOperator childResolver;
		if ((btFlags & BTREE_PHYSICAL) != 0 || virtualResolver == null) {
			childResolver = LongUnaryOperator.identity();
		}
		else if ((btFlags & BTREE_HASHED) != 0) {
			// In hashed trees (found in sealed volumes), child node ids are relative to the
			// virtual object id of the root node
			childResolver = childOid -> virtualResolver.applyAsLong(rootOid + childOid);
		}
		else {
			childResolver = virtualResolver;
		}

		APFSBTree walker =
			new APFSBTree(container, childResolver, fixedKeySize, fixedValSize, visitor, monitor);
		walker.visitNode(root, true, MAX_DEPTH);
	}

	private final APFSContainer container;
	private final LongUnaryOperator childResolver;
	private final int fixedKeySize;
	private final int fixedValSize;
	private final RecordVisitor visitor;
	private final TaskMonitor monitor;

	private APFSBTree(APFSContainer container, LongUnaryOperator childResolver, int fixedKeySize,
			int fixedValSize, RecordVisitor visitor, TaskMonitor monitor) {
		this.container = container;
		this.childResolver = childResolver;
		this.fixedKeySize = fixedKeySize;
		this.fixedValSize = fixedValSize;
		this.visitor = visitor;
		this.monitor = monitor;
	}

	private void visitNode(ByteBuffer node, boolean isRoot, int depthRemaining)
			throws IOException, CancelledException {
		monitor.checkCancelled();
		if (depthRemaining <= 0) {
			throw new IOException("B-tree too deep");
		}
		int nodeSize = node.capacity();
		int flags = Short.toUnsignedInt(node.getShort(32));
		int nkeys = node.getInt(36);
		int tocOfs = Short.toUnsignedInt(node.getShort(40));
		int tocLen = Short.toUnsignedInt(node.getShort(42));
		boolean isLeaf = (flags & BTNODE_LEAF) != 0;
		boolean isFixed = (flags & BTNODE_FIXED_KV_SIZE) != 0;

		int tocStart = BTREE_NODE_HEADER_SIZE + tocOfs;
		int keyStart = tocStart + tocLen;
		int valEnd = isRoot ? nodeSize - BTREE_INFO_SIZE : nodeSize;
		int tocEntrySize = isFixed ? 4 : 8;
		if (nkeys < 0 || keyStart > nodeSize || tocStart + (long) nkeys * tocEntrySize > nodeSize) {
			throw new IOException("Bad B-tree node header");
		}

		for (int i = 0; i < nkeys; i++) {
			int entryOfs = tocStart + i * tocEntrySize;
			int kOfs, kLen, vOfs, vLen;
			if (isFixed) {
				kOfs = Short.toUnsignedInt(node.getShort(entryOfs));
				vOfs = Short.toUnsignedInt(node.getShort(entryOfs + 2));
				kLen = fixedKeySize;
				vLen = isLeaf ? fixedValSize : OID_SIZE;
			}
			else {
				kOfs = Short.toUnsignedInt(node.getShort(entryOfs));
				kLen = Short.toUnsignedInt(node.getShort(entryOfs + 2));
				vOfs = Short.toUnsignedInt(node.getShort(entryOfs + 4));
				vLen = Short.toUnsignedInt(node.getShort(entryOfs + 6));
			}
			if (vOfs == NO_VALUE_OFFSET) {
				continue; // ghost entry, no value
			}
			int keyPos = keyStart + kOfs;
			int valPos = valEnd - vOfs;
			if (keyPos < keyStart || keyPos + kLen > nodeSize || valPos < keyStart ||
				valPos + vLen > valEnd || vLen < 0) {
				throw new IOException("Bad B-tree key/value location");
			}
			if (isLeaf) {
				visitor.visit(node.slice(keyPos, kLen).order(node.order()),
					node.slice(valPos, vLen).order(node.order()));
			}
			else {
				if (vLen < OID_SIZE) {
					throw new IOException("Bad B-tree index node value");
				}
				long childOid = node.getLong(valPos);
				long childAddr = childResolver.applyAsLong(childOid);
				if (childAddr <= 0) {
					throw new IOException(
						"Unable to resolve B-tree child node 0x%x".formatted(childOid));
				}
				visitNode(container.readBlock(childAddr), false, depthRemaining - 1);
			}
		}
	}
}
