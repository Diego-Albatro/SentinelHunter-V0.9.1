class BasePlugin:
    name = "BasePlugin"
    description = "Base plugin class"

    def run(self, session, url, log):
        """
        Must return list of vulnerability dictionaries
        """
        raise NotImplementedError
