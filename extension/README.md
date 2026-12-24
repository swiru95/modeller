# Threat Model (VS Code extension)

The review in VS Code: a holographic architecture map, side bar views for components, questions,
threats, attack paths, controls and mitigations, and a table tab for each. It runs the Python
framework next to it; it has no other dependencies.

## Install

    python3 extension/package.py
    "/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code" --install-extension extension/threat-model-0.3.0.vsix

Or without installing: open the `modeller` folder, press F5 ("Threat Model extension") and a second
window opens with the extension loaded.

The `.vsix` records where this repository is. If you move it, rebuild, or set `threatModel.home`.

## Use

Pick the hexagon icon in the activity bar. With no review open, it offers the example or a new review.

| Want | Do |
|---|---|
| The map | **Open map**, or **Open map in new window** for a floating window |
| Answer questions | **Interview me**, a property on the map, or a question in the side bar |
| See what is certain | Solid on the map and **Confirmed** in the table; dashed and **Could be** are what missing facts allow |
| Move things | Drag objects or zone titles. Positions are saved in `layout.json` beside the review |
| Undo an answer | Right-click the property: **Clear Answer** |
| Reject a threat | The circle-slash icon on the threat, with a reason. Restore it the same way |
| Wide tables | The table icon on a view's title |
| Questions for a team | The copy icon on the Questions view |
| Decide on a threat | Right-click it: accept the risk, plan a mitigation; report it done and verify it with a file |
| Sign off | The **Process** view: five gates, the exit criteria and what changed since the last signature |
| Use an AI model | **Run AI step** on the Process view. A model only proposes; hosted models are asked about first |

## Test

    python3 extension/test/run.py       # opens a throwaway VS Code window for a few seconds
