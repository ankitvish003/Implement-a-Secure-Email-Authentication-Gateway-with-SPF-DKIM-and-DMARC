import json, os
from flask import Flask, render_template
from gateway import LOG

app = Flask(__name__)


@app.route("/")
def index():
    rows = []
    if os.path.exists(LOG):
        with open(LOG) as f:
            rows = [json.loads(line) for line in f][::-1]
    return render_template("index.html", rows=rows)


if __name__ == "__main__":
    app.run(port=5000)
