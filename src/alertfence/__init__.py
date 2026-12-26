"""Put alerts into prompts so that text inside them cannot pass for structure, instructions or decisions."""

from alertfence.fence import Fenced, fence
from alertfence.signals import Signal, inspect

__version__ = "0.1.0"
__all__ = ["Fenced", "Signal", "fence", "inspect"]
