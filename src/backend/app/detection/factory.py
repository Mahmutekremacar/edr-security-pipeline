import logging
from typing import List, Type

from detection.base import BaseDetector
from detection.notifications import notifications

logger = logging.getLogger("EDR_Central")


class DetectorFactory:
    """Factory Pattern: Central registry and builder for all detectors."""
    
    _registry: List[Type[BaseDetector]] = []

    @classmethod
    def register(cls, detector_class: Type[BaseDetector]) -> Type[BaseDetector]:
        """Decorator to register a detector class into the factory."""
        if detector_class not in cls._registry:
            cls._registry.append(detector_class)
            logger.debug(f"Registered Detector: {detector_class.__name__}")
        return detector_class

    @classmethod
    def create_all_detectors(cls, notifier: notifications = None) -> List[BaseDetector]:
        """Instantiate and return a list of all registered detectors."""
        instances = []
        for detector_class in cls._registry:
            try:
                # Inject notifier if the detector's constructor accepts it
                instances.append(detector_class(notifier=notifier))
            except TypeError:
                # Fallback for detectors that do not take any arguments
                instances.append(detector_class())
        return instances