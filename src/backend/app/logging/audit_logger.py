from datetime import datetime


class AuditLogger:

    def __init__(self):

        self.log_file = (
            "audit.log"
        )

    def log(self, message):

        timestamp = (
            datetime.utcnow()
            .isoformat()
        )

        with open(

                self.log_file,

                "a",

                encoding="utf-8"

        ) as f:

            f.write(

                f"[{timestamp}] "
                f"{message}\n"
            )


audit_logger = AuditLogger()