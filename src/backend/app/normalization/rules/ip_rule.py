import ipaddress


class IPRule:

    def apply(self, event):

        if "source_ip" in event:

            try:

                ipaddress.ip_address(
                    event["source_ip"]
                )

            except:

                event["source_ip"] = (
                    "invalid"
                )

        return event