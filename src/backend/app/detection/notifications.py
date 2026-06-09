import multiprocessing

from PySide6.QtWidgets import QApplication, QMainWindow, QMessageBox


def _get_or_create_app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


def _show_notification_dialog() -> None:
    app = _get_or_create_app()

    window = QMainWindow()
    window.setWindowTitle("Test")

    window_width = 500
    window_height = 500

    screen = app.primaryScreen()
    screen_geometry = screen.availableGeometry()

    x = (screen_geometry.width() - window_width) // 2
    y = (screen_geometry.height() - window_height) // 2
    window.setGeometry(x, y, window_width, window_height)

    msg = QMessageBox(window)
    msg.setWindowTitle("Potentieller Virus gefunden")
    msg.setText("What do you wanna do now?")
    msg.setIcon(QMessageBox.Icon.Critical)

    open_logs_btn = msg.addButton("Open Log", QMessageBox.ButtonRole.ActionRole)
    msg.addButton("Dismiss", QMessageBox.ButtonRole.ActionRole)

    msg.exec()

    if msg.clickedButton() == open_logs_btn:
        msg.setText("Open Log clicked")


class notifications:
    def get_notification(self) -> None:
        process = multiprocessing.Process(target=_show_notification_dialog)
        process.start()
        process.join()
