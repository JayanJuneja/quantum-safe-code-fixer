import app

SECRET = b'the plan is in the blue folder'
DATA = b"the plan is in the blue folder"

def make(folder):
    app.save(folder, DATA)

def check(folder):
    assert app.read(folder) == DATA
