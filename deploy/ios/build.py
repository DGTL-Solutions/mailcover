#!/usr/bin/env python3
"""Builds the Apple Shortcuts offered on mailcover.de.

    python3 deploy/ios/build.py          # writes deploy/ios/*.plist
    python3 deploy/ios/build.py --sign   # also signs them into site/dl/ (macOS only)

Each shortcut runs one command over SSH with the key the Shortcuts app creates on the device.
That key is used for nothing else, so it is a dedicated mailcover key by construction.
"""
import pathlib, plistlib, subprocess, sys, tempfile, uuid

HOST = "ssh.mailcover.de"
OBJ = "￼"  # placeholder for a variable inside a text field
here = pathlib.Path(__file__).parent
dl = here.parent.parent / "site" / "dl"


class Shortcut:
    def __init__(self, comment):
        self.actions = []
        self.questions = []
        self.add("comment", WFCommentActionText=comment)

    def add(self, ident, output=None, **params):
        """Adds an action and returns a reference to its output."""
        u = str(uuid.uuid5(uuid.NAMESPACE_URL, f"mailcover/{len(self.actions)}/{ident}")).upper()
        if output:
            params["UUID"] = u
        self.actions.append({"WFWorkflowActionIdentifier": "is.workflow.actions." + ident,
                             "WFWorkflowActionParameters": params})
        return {"OutputName": output, "OutputUUID": u, "Type": "ActionOutput"} if output else None

    def ssh(self, *parts):
        return self.add("runsshscript", "Shell Script Result", WFSSHHost=HOST, WFSSHPort="22",
                        WFSSHUser="mailcover", WFSSHAuthenticationType="SSH Key", WFSSHScript=text(*parts))

    def match(self, pattern, src):
        return self.add("text.match", "Matches", WFMatchTextPattern=pattern, WFMatchTextCaseSensitive=True,
                        text=text(src))

    def plist(self, glyph, color, types=()):
        return {
            "WFWorkflowActions": self.actions,
            "WFWorkflowClientVersion": "2605.0.5",
            "WFWorkflowHasShortcutInputVariables": False,
            "WFWorkflowIcon": {"WFWorkflowIconGlyphNumber": glyph, "WFWorkflowIconStartColor": color},
            "WFWorkflowImportQuestions": self.questions,
            "WFWorkflowInputContentItemClasses": [],
            "WFWorkflowMinimumClientVersion": 900,
            "WFWorkflowMinimumClientVersionString": "900",
            "WFWorkflowOutputContentItemClasses": [],
            "WFWorkflowTypes": list(types),
        }


def text(*parts):
    """A text field made of literal strings and action outputs."""
    s, att = "", {}
    for p in parts:
        if isinstance(p, str):
            s += p
        else:
            att[f"{{{len(s)}, 1}}"] = p
            s += OBJ
    return {"Value": {"string": s, "attachmentsByRange": att}, "WFSerializationType": "WFTextTokenString"}


def ref(out):
    return {"Value": out, "WFSerializationType": "WFTextTokenAttachment"}


def show(sc, *parts):
    sc.add("showresult", Text=text(*parts))


def alert(sc, title, *parts):
    sc.add("alert", WFAlertActionTitle=title, WFAlertActionMessage=text(*parts), WFAlertActionCancelButtonShown=False)


def ask(sc, prompt):
    return sc.add("ask", "Provided Input", WFAskActionPrompt=prompt, WFInputType="Text")


def new_alias():
    sc = Shortcut("mailcover: makes a new alias that forwards to your confirmed address and copies it.")
    sc.questions.append({"ActionIndex": 1, "Category": "Parameter", "DefaultValue": "",
                         "ParameterKey": "WFTextActionText",
                         "Text": "Which confirmed address should new aliases forward to?"})
    to = sc.add("gettext", "Text", WFTextActionText="you@example.com")
    alias = sc.ssh("new ", to)
    sc.add("setclipboard", WFInput=ref(alias))
    sc.add("notification", WFNotificationActionTitle="Alias copied", WFNotificationActionBody=text(alias))
    return sc.plist(59511, 463140863, ("NCWidget", "WatchKit"))


def delete_alias():
    sc = Shortcut("mailcover: deletes an alias. From then on, mail to it bounces.")
    a = ask(sc, "Which alias should be deleted? Mail to it will bounce.")
    out = sc.ssh("off ", a)
    show(sc, out)
    return sc.plist(59772, 4282601983)


def buy():
    sc = Shortcut("mailcover: buys aliases. Copies the voucher, then opens your Monero wallet with the payment filled in.")
    items = sc.add("list", "List", WFItems=["20", "100"])
    n = sc.add("choosefromlist", "Chosen Item", WFInput=ref(items),
               WFChooseFromListActionPrompt="How many aliases? 20 for €5, 100 for €15. Paid once, in Monero.")
    out = sc.ssh("buy ", n)
    voucher = sc.match(r"(?<=voucher:  )\S+", out)
    uri = sc.match(r"monero:\S+", out)
    sc.add("setclipboard", WFInput=ref(voucher))
    alert(sc, "Save your voucher", voucher, "\n\nIt is copied to the clipboard. Save it now, in your notes or "
          "password manager: it is your only proof of payment and is shown just this once.\n\n"
          "Your wallet opens next. About 6 minutes after paying, run \"mailcover Redeem\".")
    sc.add("openurl", WFInput=ref(uri))
    return sc.plist(59446, 4271458815)


def redeem():
    sc = Shortcut("mailcover: redeems a paid voucher. The first time, this creates your account.")
    v = ask(sc, "Paste your voucher")
    out = sc.ssh("redeem ", v)
    show(sc, out, "\n\nNext: run \"mailcover Verify\" to confirm your address.")
    return sc.plist(59446, 4271458815)


def verify():
    sc = Shortcut("mailcover: confirms one of your addresses. Opens a prepared email to send from that address.")
    out = sc.ssh("verify")
    to = sc.match(r"v-\S+@\S+", out)
    code = sc.match(r"(?<=subject:  mailcover )\S+", out)
    alert(sc, "Confirm your address", "Your mail app opens with the message ready. Send it from the address "
          "you want to confirm, within 30 minutes, without changing the subject.\n\n"
          "Then run \"mailcover Status\" to check.")
    url = sc.add("gettext", "Text", WFTextActionText=text("mailto:", to, "?subject=mailcover%20", code))
    sc.add("openurl", WFInput=ref(url))
    return sc.plist(59511, 463140863)


def link():
    sc = Shortcut("mailcover: adds this device to the account you already use on your computer.")
    c = ask(sc, "On your computer, run: ssh ssh.mailcover.de link\nThen enter the code it shows")
    out = sc.ssh("link ", c)
    show(sc, out)
    return sc.plist(59511, 463140863)


def status():
    sc = Shortcut("mailcover: shows your credits, confirmed addresses and devices.")
    show(sc, sc.ssh("status"))
    return sc.plist(59511, 463140863)


SHORTCUTS = {
    "mailcover New Alias": new_alias,
    "mailcover Delete Alias": delete_alias,
    "mailcover Buy": buy,
    "mailcover Redeem": redeem,
    "mailcover Verify": verify,
    "mailcover Status": status,
    "mailcover Link Device": link,
}


def slug(name):
    return name.lower().replace("mailcover ", "").replace(" ", "-")


def main():
    sign = "--sign" in sys.argv[1:]
    if sign:
        dl.mkdir(exist_ok=True)
    for name, make in SHORTCUTS.items():
        src = here / (slug(name) + ".shortcut.plist")
        src.write_bytes(plistlib.dumps(make(), fmt=plistlib.FMT_XML, sort_keys=True))
        if sign:
            with tempfile.TemporaryDirectory() as t:
                # The file name becomes the shortcut's name on import
                unsigned = pathlib.Path(t) / (name + ".shortcut")
                unsigned.write_bytes(plistlib.dumps(make(), fmt=plistlib.FMT_BINARY))
                subprocess.run(["shortcuts", "sign", "--mode", "anyone", "--input", unsigned,
                                "--output", dl / (slug(name) + ".shortcut")], check=True)
        print(src.name)


if __name__ == "__main__":
    main()
