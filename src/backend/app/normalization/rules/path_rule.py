import os


class PathRule:

    def apply(self, event):

        if "process" in event:

            event["process"] = (
                os.path.basename(
                    event["process"]
                )
            )

        return event