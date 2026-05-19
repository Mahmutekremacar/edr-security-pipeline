class FeatureExtractor:

    def extract(self, event):

        return {

            "has_user":

                "username" in event,

            "has_ip":

                "source_ip" in event,

            "has_process":

                "process" in event
        }