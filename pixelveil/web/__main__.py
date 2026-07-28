"""Entry point so ``python -m pixelveil.web`` starts the dev server."""

from .app import create_app

if __name__ == "__main__":
    create_app().run(debug=True)
