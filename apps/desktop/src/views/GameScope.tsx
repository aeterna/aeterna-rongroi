// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.

// States which game files this scan checked, before any "not found" count can be read as covering every game.

import { useTranslation } from "react-i18next";
import "./GameScope.css";

export function GameScope() {
  const { t } = useTranslation("report");
  return (
    <div className="game-scope" role="note">
      <span className="mark mark-unmeasured" aria-hidden="true" />
      <div className="game-scope-body">
        <h2 className="game-scope-title">{t("game_scope.title")}</h2>
        <p className="game-scope-text">{t("game_scope.body")}</p>
        <details className="game-scope-more">
          <summary>{t("game_scope.more")}</summary>
          <p>{t("game_scope.more_text")}</p>
        </details>
      </div>
    </div>
  );
}
