import csv
import io


class CsvParser:

    def parse(self, raw_event):

        reader = csv.DictReader(

            io.StringIO(raw_event)
        )

        return next(reader)