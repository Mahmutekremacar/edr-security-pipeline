import sys 
from PySide6.QtWidgets import QApplication, QMessageBox, QMainWindow

class notifications:
    def __init__(self):
        self.app = QApplication(sys.argv)
        self.window = QMainWindow()
        self.window.setWindowTitle("Test")

        window_width = 500 #Popup Fenster Größe
        window_heigth = 500

        screen = self.app.primaryScreen()
        screen_geometry = screen.availableGeometry()

        x = (screen_geometry.width() - window_width) // 2
        y = (screen_geometry.height() - window_heigth) // 2
        self.window.setGeometry(x, y, window_width, window_heigth)
    

    def get_notification(self):
        msg = QMessageBox(self.window)
        msg.setWindowTitle("Potentieller Virus gefunden")
        msg.setText("What do you wanna do now?")
        msg.setIcon(QMessageBox.Icon.Critical)

        open_logs_btn = msg.addButton("Open Log", QMessageBox.ButtonRole.ActionRole)
        dismiss_btn = msg.addButton("Dismiss", QMessageBox.ButtonRole.ActionRole)

        msg.exec() #Öffnet das Fenster und wartet auf einen Click

        
        if msg.clickedButton() == open_logs_btn:
            msg.setText("Deine MUTTER")
        elif msg.clickedButton() == dismiss_btn:
            sys.exit()


test = notifications()
test.get_notification()