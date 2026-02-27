from abc import ABC, abstractmethod

class BaseEngine(ABC):
    name = "Base Engine"
    severity = "Low"

    @abstractmethod
    def detect(self, target, request_engine):
        pass

    @abstractmethod
    def verify(self, target, request_engine):
        pass

    @abstractmethod
    def explain(self):
        pass

    @abstractmethod
    def remediation(self):
        pass