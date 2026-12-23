# Threat Model (VS Code extension)

The review in VS Code: a holographic architecture map, side bar views for components, questions,
threats, attack paths, controls and mitigations, and a table tab for each. It runs the Python
framework next to it; it has no other dependencies.

## Install

    python3 extension/package.py
    "/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code" --install-extension extension/threat-model-0.1.0.vsix

Or without installing: open the `modeller` folder, press F5 ("Threat Model extension") and a second
window opens with the extension loaded.

The `.vsix` records where this repository is. If you move it, rebuild, or set `threatModel.home`.

## Use

Open a folder that contains a `review.json`, then pick the hexagon icon in the activity bar.

| Want | Do |
|---|---|
| The map | **Open map** (globe), or **Open map in new window** for a floating window you can put on another screen |
| Move things | Drag objects or zone titles. Positions are saved in `layout.json` beside the review |
| Change a fact | Click a property on the map, in Components, or a question. Only the listed values are offered |
| Undo an answer | Right-click the property: **Make unknown again** |
| Reject a threat | The circle-slash icon on the threat, with a reason. Restore it the same way |
| Wide tables | The table icon on a view's title |

## Test

    python3 extension/test/run.py       # opens a throwaway VS Code window for a few seconds
