from datetime import datetime


class TimestampRule:

    def apply(self, event):

        if "timestamp" not in event:

            event["timestamp"] = (

                datetime.utcnow()
                .isoformat()
            )

        return event