import asyncio
import httpx


URL = (
    "http://127.0.0.1:8000"
)


async def send_event(

        client_id,

        event_type
):

    payload = {

        "source": client_id,

        "messages": [

            {

                "event_type": event_type,

                "source_ip":
                    "192.168.1.10",

                "dest_ip":
                    "8.8.8.8",

                "source_port":
                    51515,

                "dest_port":
                    4444,

                "protocol":
                    "tcp"
            }
        ]
    }

    async with httpx.AsyncClient() as client:

        response = await client.post(

            f"{URL}/api/ingest/json/{client_id}",

            json=payload
        )

        print(

            client_id,

            response.status_code,

            response.json()
        )


async def main():

    tasks = []

    for i in range(20):

        tasks.append(

            send_event(

                f"agent-{i}",

                "network"
            )
        )

    await asyncio.gather(*tasks)


asyncio.run(main())