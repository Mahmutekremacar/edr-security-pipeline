from . import command_and_control
from . import execution
from . import defense_evasion
from . import memory
from . import persistence
from . import custom
from . import linux_auditd

from detection.factory import DetectorFactory

ALL_DETECTORS = DetectorFactory.create_all_detectors()