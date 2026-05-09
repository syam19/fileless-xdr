
import queue

# SINGLE GLOBAL EVENT QUEUE (authoritative)
# maxsize=100 prevents unbounded memory growth when the live monitor
# produces events faster than the rule engine can consume them.
# This is standard backpressure — real EDR agents use fixed ring buffers.
AGENT_EVENT_QUEUE = queue.Queue(maxsize=100)
