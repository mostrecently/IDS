from app_gui import HybridIDSApp


if __name__ == "__main__":
    app = HybridIDSApp(config_path="config.json")
    app.mainloop()