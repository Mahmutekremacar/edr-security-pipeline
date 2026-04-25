class DummyPipeline:
    def process_batch(self, messages, source=None):
        return {
            "status": "received",
            "message_count": len(messages),
            "source": source
        }