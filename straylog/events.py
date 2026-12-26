"""HDFS event dictionary and the parser from raw line to event number.

Order matters: specific patterns are tried before general ones. The same list is
written to model.json, so the browser uses exactly these patterns.
"""
import re

# (event number, regular expression, label)
HDFS_EVENTS = [
    (1, r"Adding an already existing block", "Tried to add a block that already exists"),
    (2, r"Verification succeeded for", "Block verification succeeded"),
    (4, r"Got exception while serving", "Exception while serving a block"),
    (3, r"Served block .* to ", "Block served to a client"),
    (6, r"Received block .* src: .* dest: .* of size", "Replicated block received"),
    (9, r"Received block .* of size .* from", "Block fully received"),
    (5, r"Receiving block .* src: .* dest:", "Block receive started"),
    (7, r"writeBlock .* received exception", "Block write cut off by an exception"),
    (8, r"PacketResponder .* for block .* Interrupted", "Packet responder interrupted"),
    (11, r"PacketResponder .* for block .* terminating", "Packet responder finished"),
    (10, r"PacketResponder .* Exception", "Packet responder threw an exception"),
    (12, r"Exception writing block .* to mirror", "Exception while writing a block to its mirror"),
    (13, r"Receiving empty packet for block", "Empty packet received for a block"),
    (14, r"Exception in receiveBlock for block", "Exception while receiving a block"),
    (15, r"Changing block file offset of block", "Block file offset changed"),
    (16, r"Transmitted block .* to ", "Block transferred to another node"),
    (17, r"Failed to transfer .* to .* got", "Block transfer failed"),
    (18, r"Starting thread to transfer block", "Block transfer started"),
    (19, r"Reopen Block", "Block reopened"),
    (20, r"Unexpected error trying to delete block", "Unexpected error while deleting a block"),
    (21, r"Deleting block .* file", "Block file deleted"),
    (22, r"NameSystem.*allocateBlock:", "New block allocated"),
    (23, r"NameSystem.*delete:.*is added to invalidSet of", "Block queued for deletion"),
    (24, r"Removing block .*from neededReplications", "Orphan block dropped from the replication queue"),
    (25, r"BLOCK\* ask .* to replicate", "Node asked to replicate a block"),
    (28, r"addStoredBlock request received for .*does not belong to any file", "Record received for a block that belongs to no file"),
    (27, r"Redundant addStoredBlock request", "Repeated record request for the same replica"),
    (26, r"addStoredBlock: blockMap updated", "Replica recorded in the block map"),
    (29, r"PendingReplicationMonitor timed out block", "Replication timed out"),
    (30, r"BLOCK\* ask .* to delete", "Node asked to delete a block"),
]
N_EVENTS = 31  # 0: start/end, 1..30: events
_COMPILED = [(i, re.compile(p)) for i, p, _ in HDFS_EVENTS]


def parse_hdfs(line):
    """Event number of a raw HDFS line, or None if not recognised."""
    for i, rx in _COMPILED:
        if rx.search(line):
            return i
    return None
