from app.pipeline.pipeline_builder import (
    build_pipeline
)

from app.pipeline.pipeline_context import (
    PipelineContext
)

from app.runtime.metrics import (
    metrics
)

from app.runtime.dead_letter_queue import (
    dead_letter_events
)



async def worker(queue):

    pipeline = build_pipeline()

    while True:

        event = await queue.get()

        try:

            context = PipelineContext(
                event
            )

            result = pipeline.execute(
                context
            )



            metrics[
                "processed_events"
            ] += 1

        except Exception as e:

            metrics[
                "failed_events"
            ] += 1

            dead_letter_events.append({

                "event": str(event),

                "error": str(e)
            })

        finally:

            queue.task_done()