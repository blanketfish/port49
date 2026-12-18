# Makes the fields session's view-only user and token in Nautobot. run.sh gives this text to
# `nautobot-server shell --command`, and the token on stdin, so the text holds no credential.
#
# A failure prints one line that starts with "view-user: ": the step, the exception's class, the line
# here, and the names of the fields, the column or the constraint it is about. It never prints an
# exception's message, which can quote a value. Some releases run this inside a function, so it
# defines none and uses no comprehension.
import sys

step, model = "read the token", "nothing"
try:
    key = sys.stdin.read().strip()
    step, model = "load the models", "users.User and users.Token"
    from django.contrib.auth import get_user_model
    from nautobot.users.models import Token

    step, model = "make the user", "users.User"
    user = get_user_model().objects.create_user(username="port49-view")
    step, model = "make the token", "users.Token"
    Token.objects.create(user=user, key=key, write_enabled=False)
    print("view-user: made")
except Exception as e:
    about = []
    if hasattr(e, "error_dict"):
        about.append("fields " + ", ".join(sorted(e.error_dict)))
    diag = getattr(e.__cause__, "diag", None)
    for name in ("table_name", "column_name", "constraint_name"):
        if getattr(diag, name, None):
            about.append(name + " " + getattr(diag, name))
    where = "%s.%s at line %d" % (type(e).__module__, type(e).__name__, e.__traceback__.tb_lineno)
    print("view-user: could not %s (%s): %s" % (step, model, "; ".join([where] + about)))
    sys.exit(1)
