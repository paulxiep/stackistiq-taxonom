# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Rachapong Chirarattananon
"""Tests for stackistiq-extract/scripts/render.py. Run in Docker: docker compose run --rm test"""
import copy
import json
import shutil
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "stackistiq-extract" / "scripts"))
import render  # noqa: E402

TAXONOMY = json.loads((ROOT / "stackistiq-extract" / "taxonom.json").read_text(encoding="utf-8"))
EXAMPLE = json.loads((ROOT / "examples" / "example.stackistiq.json").read_text(encoding="utf-8"))
SVG_NS = "{http://www.w3.org/2000/svg}"
GE, DASH = "≥", "—"


# Hand-maintained expectations shared (as a copy) with creche/renderer/test/render.test.ts:
# both renderers must produce the same summary, repository and matrix rows for these artifacts.
CONSISTENCY = json.loads(r'''{
 "artifacts": {
  "identity_conflict": {
   "artifact_version": "0.1",
   "taxonom_version": "0.1.0",
   "generated_at": "2026-01-01T00:00:00Z",
   "generator": {
    "name": "stackistiq-extract",
    "version": "0.2.0"
   },
   "scope": "contributors",
   "repos": [
    {
     "id": "repo-1",
     "name": "Project 1",
     "fingerprint": {
      "kind": "git-root-commit",
      "value": "a830e332d410b75339036464d0d7b8911627bab5"
     },
     "history": "full",
     "scope": "contributors",
     "incomplete": "identity_conflict"
    },
    {
     "id": "repo-2",
     "name": "Project 2",
     "fingerprint": {
      "kind": "git-root-commit",
      "value": "cceb1554abe5cda022d7442230e994492948301d"
     },
     "history": "full",
     "scope": "contributors",
     "incomplete": "identity_conflict"
    }
   ],
   "projects": [
    {
     "id": "project-1",
     "name": "Project 1",
     "anonymised": true,
     "repo": "repo-1",
     "languages": {
      "python": {
       "files": 1,
       "code": 1,
       "comment": 0,
       "blank": 0
      }
     }
    },
    {
     "id": "project-2",
     "name": "Project 2",
     "anonymised": true,
     "repo": "repo-2",
     "languages": {
      "python": {
       "files": 1,
       "code": 1,
       "comment": 0,
       "blank": 0
      }
     }
    }
   ],
   "commits": [
    {
     "repo": "repo-1",
     "projects": [
      "project-1"
     ],
     "commits": 1,
     "merges": 0
    }
   ],
   "entries": [
    {
     "technology": "fastapi",
     "ecosystem": "python",
     "function": "api",
     "observations": [
      {
       "project": "project-1",
       "source": "detected",
       "confidence": "medium",
       "use": "found",
       "evidence": [
        {
         "kind": "import",
         "ref": "file-1.py"
        }
       ]
      },
      {
       "project": "project-2",
       "source": "detected",
       "confidence": "medium",
       "use": "found",
       "evidence": [
        {
         "kind": "import",
         "ref": "file-1.py"
        }
       ]
      }
     ]
    },
    {
     "technology": "starlette",
     "ecosystem": "python",
     "function": "api",
     "observations": [
      {
       "project": "project-1",
       "source": "built_on",
       "confidence": "medium",
       "evidence": [
        {
         "kind": "inferred",
         "ref": "built_on:fastapi"
        }
       ]
      },
      {
       "project": "project-2",
       "source": "built_on",
       "confidence": "medium",
       "evidence": [
        {
         "kind": "inferred",
         "ref": "built_on:fastapi"
        }
       ]
      }
     ]
    }
   ]
  },
  "nested": {
   "artifact_version": "0.1",
   "taxonom_version": "1.0.0",
   "generated_at": "2026-01-01T00:00:00Z",
   "scope": "contributors",
   "repos": [
    {
     "id": "o",
     "name": "o",
     "fingerprint": {
      "kind": "path-hash",
      "value": "00000000000000000000000000000000"
     },
     "history": "full",
     "scope": "contributors"
    },
    {
     "id": "i",
     "name": "i",
     "fingerprint": {
      "kind": "path-hash",
      "value": "00000000000000000000000000000000"
     },
     "history": "full",
     "scope": "contributors"
    }
   ],
   "projects": [
    {
     "id": "outer",
     "name": "outer",
     "repo": "o",
     "languages": {
      "python": {
       "files": 1,
       "code": 1,
       "comment": 0,
       "blank": 0
      }
     }
    },
    {
     "id": "inner",
     "name": "inner",
     "parent": "outer",
     "repo": "i",
     "languages": {
      "python": {
       "files": 1,
       "code": 2,
       "comment": 0,
       "blank": 0
      }
     }
    }
   ],
   "commits": [
    {
     "repo": "o",
     "projects": [
      "outer"
     ],
     "commits": 1,
     "merges": 0
    },
    {
     "repo": "i",
     "projects": [
      "inner"
     ],
     "commits": 1,
     "merges": 0
    }
   ],
   "entries": [
    {
     "technology": "fastapi",
     "ecosystem": "python",
     "function": "api",
     "observations": [
      {
       "project": "outer",
       "source": "detected",
       "confidence": "high",
       "use": "found",
       "evidence": [
        {
         "kind": "package",
         "ref": "pyproject.toml"
        }
       ]
      }
     ]
    },
    {
     "technology": "axum",
     "ecosystem": "rust",
     "function": "api",
     "observations": [
      {
       "project": "inner",
       "source": "detected",
       "confidence": "high",
       "use": "found",
       "evidence": [
        {
         "kind": "package",
         "ref": "pyproject.toml"
        }
       ]
      }
     ]
    }
   ]
  },
  "nongit_outer": {
   "artifact_version": "0.1",
   "taxonom_version": "1.0.0",
   "generated_at": "2026-01-01T00:00:00Z",
   "scope": "contributors",
   "repos": [
    {
     "id": "o",
     "name": "o",
     "fingerprint": {
      "kind": "path-hash",
      "value": "00000000000000000000000000000000"
     },
     "history": "none",
     "scope": "all"
    },
    {
     "id": "i",
     "name": "i",
     "fingerprint": {
      "kind": "path-hash",
      "value": "00000000000000000000000000000000"
     },
     "history": "full",
     "scope": "contributors"
    }
   ],
   "projects": [
    {
     "id": "outer",
     "name": "outer",
     "repo": "o",
     "languages": {
      "python": {
       "files": 1,
       "code": 1,
       "comment": 0,
       "blank": 0
      }
     }
    },
    {
     "id": "inner",
     "name": "inner",
     "parent": "outer",
     "repo": "i",
     "languages": {
      "python": {
       "files": 1,
       "code": 5,
       "comment": 0,
       "blank": 0
      }
     }
    }
   ],
   "commits": [
    {
     "repo": "i",
     "projects": [
      "inner"
     ],
     "commits": 2,
     "merges": 0
    }
   ],
   "entries": [
    {
     "technology": "fastapi",
     "ecosystem": "python",
     "function": "api",
     "observations": [
      {
       "project": "outer",
       "source": "detected",
       "confidence": "high",
       "use": "found",
       "evidence": [
        {
         "kind": "package",
         "ref": "pyproject.toml"
        }
       ]
      }
     ]
    },
    {
     "technology": "axum",
     "ecosystem": "rust",
     "function": "api",
     "observations": [
      {
       "project": "inner",
       "source": "detected",
       "confidence": "high",
       "use": "found",
       "evidence": [
        {
         "kind": "package",
         "ref": "pyproject.toml"
        }
       ]
      }
     ]
    }
   ]
  },
  "empty_contributors": {
   "artifact_version": "0.1",
   "taxonom_version": "1.0.0",
   "generated_at": "2026-01-01T00:00:00Z",
   "scope": "contributors",
   "repos": [
    {
     "id": "o",
     "name": "o",
     "fingerprint": {
      "kind": "path-hash",
      "value": "00000000000000000000000000000000"
     },
     "history": "none",
     "scope": "all"
    }
   ],
   "projects": [
    {
     "id": "folder",
     "name": "folder",
     "repo": "o",
     "languages": {
      "python": {
       "files": 1,
       "code": 3,
       "comment": 0,
       "blank": 0
      }
     }
    }
   ],
   "commits": [],
   "entries": [
    {
     "technology": "fastapi",
     "ecosystem": "python",
     "function": "api",
     "observations": [
      {
       "project": "folder",
       "source": "detected",
       "confidence": "high",
       "use": "found",
       "evidence": [
        {
         "kind": "package",
         "ref": "pyproject.toml"
        }
       ]
      }
     ]
    }
   ]
  },
  "incomplete_missing": {
   "artifact_version": "0.1",
   "taxonom_version": "1.0.0",
   "generated_at": "2026-01-01T00:00:00Z",
   "scope": "contributors",
   "repos": [
    {
     "id": "r",
     "name": "r",
     "fingerprint": {
      "kind": "path-hash",
      "value": "00000000000000000000000000000000"
     },
     "history": "full",
     "scope": "contributors",
     "incomplete": "missing_objects"
    }
   ],
   "projects": [
    {
     "id": "p",
     "name": "p",
     "repo": "r"
    }
   ],
   "commits": [],
   "entries": []
  },
  "incomplete_mixed": {
   "artifact_version": "0.1",
   "taxonom_version": "1.0.0",
   "generated_at": "2026-01-01T00:00:00Z",
   "scope": "contributors",
   "repos": [
    {
     "id": "c",
     "name": "c",
     "fingerprint": {
      "kind": "path-hash",
      "value": "00000000000000000000000000000000"
     },
     "history": "full",
     "scope": "contributors"
    },
    {
     "id": "t",
     "name": "t",
     "fingerprint": {
      "kind": "path-hash",
      "value": "00000000000000000000000000000000"
     },
     "history": "full",
     "scope": "contributors",
     "incomplete": "time_budget"
    }
   ],
   "projects": [
    {
     "id": "ok",
     "name": "ok",
     "repo": "c",
     "languages": {
      "python": {
       "files": 1,
       "code": 4,
       "comment": 0,
       "blank": 0
      }
     }
    },
    {
     "id": "slow",
     "name": "slow",
     "repo": "t",
     "languages": {
      "python": {
       "files": 1,
       "code": 2,
       "comment": 0,
       "blank": 0
      }
     }
    }
   ],
   "commits": [
    {
     "repo": "c",
     "projects": [
      "ok"
     ],
     "commits": 1,
     "merges": 0
    },
    {
     "repo": "t",
     "projects": [
      "slow"
     ],
     "commits": 1,
     "merges": 0
    }
   ],
   "entries": [
    {
     "technology": "fastapi",
     "ecosystem": "python",
     "function": "api",
     "observations": [
      {
       "project": "ok",
       "source": "detected",
       "confidence": "high",
       "use": "found",
       "evidence": [
        {
         "kind": "package",
         "ref": "pyproject.toml"
        }
       ]
      }
     ]
    },
    {
     "technology": "axum",
     "ecosystem": "rust",
     "function": "api",
     "observations": [
      {
       "project": "slow",
       "source": "detected",
       "confidence": "high",
       "use": "found",
       "evidence": [
        {
         "kind": "package",
         "ref": "pyproject.toml"
        }
       ]
      }
     ]
    }
   ]
  },
  "shallow_empty": {
   "artifact_version": "0.1",
   "taxonom_version": "1.0.0",
   "generated_at": "2026-01-01T00:00:00Z",
   "scope": "contributors",
   "repos": [
    {
     "id": "s",
     "name": "s",
     "fingerprint": {
      "kind": "path-hash",
      "value": "00000000000000000000000000000000"
     },
     "history": "shallow",
     "scope": "contributors"
    }
   ],
   "projects": [
    {
     "id": "p",
     "name": "p",
     "repo": "s"
    }
   ],
   "commits": [],
   "entries": []
  },
  "shallow_incomplete": {
   "artifact_version": "0.1",
   "taxonom_version": "1.0.0",
   "generated_at": "2026-01-01T00:00:00Z",
   "scope": "contributors",
   "repos": [
    {
     "id": "s",
     "name": "s",
     "fingerprint": {
      "kind": "path-hash",
      "value": "00000000000000000000000000000000"
     },
     "history": "shallow",
     "scope": "contributors",
     "incomplete": "time_budget"
    },
    {
     "id": "u",
     "name": "u",
     "fingerprint": {
      "kind": "path-hash",
      "value": "00000000000000000000000000000000"
     },
     "history": "full",
     "scope": "contributors",
     "incomplete": "unreadable"
    }
   ],
   "projects": [
    {
     "id": "p",
     "name": "p",
     "repo": "s"
    },
    {
     "id": "q",
     "name": "q",
     "repo": "u"
    }
   ],
   "commits": [],
   "entries": []
  },
  "unreadable_all_scope": {
   "artifact_version": "0.1",
   "taxonom_version": "1.0.0",
   "generated_at": "2026-01-01T00:00:00Z",
   "scope": "all",
   "repos": [
    {
     "id": "u",
     "name": "u",
     "fingerprint": {
      "kind": "path-hash",
      "value": "00000000000000000000000000000000"
     },
     "history": "full",
     "scope": "all",
     "incomplete": "unreadable"
    }
   ],
   "projects": [
    {
     "id": "p",
     "name": "p",
     "repo": "u",
     "languages": {
      "python": {
       "files": 1,
       "code": 3,
       "comment": 0,
       "blank": 0
      }
     }
    }
   ],
   "commits": [],
   "entries": [
    {
     "technology": "fastapi",
     "ecosystem": "python",
     "function": "api",
     "observations": [
      {
       "project": "p",
       "source": "detected",
       "confidence": "high",
       "use": "found",
       "evidence": [
        {
         "kind": "package",
         "ref": "pyproject.toml"
        }
       ]
      }
     ]
    }
   ]
  }
 },
 "expected": {
  "identity_conflict": {
   "main": {
    "summary": [
     [
      "Project 1",
      "≥1",
      "Python",
      "≥1",
      "≥0"
     ],
     [
      "Project 2",
      "≥1",
      "Python",
      "≥0",
      "≥0"
     ]
    ],
    "repos": [],
    "cells": [
     "backend/python: FastAPI, Starlette"
    ]
   },
   "separate": null,
   "empty": null,
   "note": "2 repositories are incomplete (2 identity conflict)",
   "markdown": "| | Python |\n|---|---|\n| **Backend** | FastAPI, *Starlette* |\n\n| Project | Code | Top languages | Commits | Merges |\n|---|--:|---|--:|--:|\n| Project 1 | ≥1 | Python | ≥1 | ≥0 |\n| Project 2 | ≥1 | Python | ≥0 | ≥0 |\n\n2 repositories are incomplete (2 identity conflict)",
   "alt": "![Stack matrix: Python](s.svg)"
  },
  "example": {
   "main": {
    "summary": [
     [
      "code",
      "≥11.6k",
      "Rust, Java, TypeScript",
      "≥270",
      "≥17"
     ],
     [
      "atlas-api",
      "3.1k",
      "Rust, TypeScript, CSS",
      "155",
      "11"
     ],
     [
      "dashboard",
      "980",
      "TypeScript, CSS",
      "35",
      "3"
     ],
     [
      "ledger-service",
      "3.1k",
      "Java",
      "75",
      "6"
     ],
     [
      "voxel-sandbox",
      "≥5.4k",
      "Rust",
      "≥40",
      "≥0"
     ],
     [
      "api",
      "1.3k",
      "Python",
      "66",
      "5"
     ],
     [
      "web",
      "2.3k",
      "TypeScript",
      "56",
      "4"
     ]
    ],
    "repos": [
     [
      "atlas-api",
      "3.1k",
      "Rust, TypeScript, CSS",
      "155",
      "11"
     ],
     [
      "api + web",
      "3.6k",
      "TypeScript, Python",
      "116",
      "8"
     ]
    ],
    "cells": [
     "backend/javascript: Next.js",
     "backend/python: FastAPI",
     "backend/rust: Axum",
     "concurrency/rust: Tokio",
     "database/shared: PostgreSQL",
     "frontend/javascript: Next.js, React",
     "graphics/javascript: Three.js",
     "graphics/rust: Bevy",
     "infrastructure/shared: Docker"
    ]
   },
   "separate": {
    "summary": [
     [
      "code / data-notebooks",
      "540",
      "Python",
      "—",
      "—"
     ]
    ],
    "repos": [],
    "cells": [
     "backend/python: FastAPI",
     "data/python: Polars"
    ]
   },
   "empty": null,
   "note": null,
   "markdown": "| | JavaScript / TypeScript | Python | Rust | Shared |\n|---|---|---|---|---|\n| **Backend** | Next.js | FastAPI | Axum | — |\n| **Frontend** | Next.js, *React* | — | — | — |\n| **Graphics** | Three.js | — | Bevy | — |\n| **Databases** | — | — | — | PostgreSQL |\n| **Async &amp; concurrency** | — | — | Tokio | — |\n| **Infrastructure** | — | — | — | Docker |\n\n| Project | Code | Top languages | Commits | Merges |\n|---|--:|---|--:|--:|\n| code | ≥11.6k | Rust, Java, TypeScript | ≥270 | ≥17 |\n| · atlas-api | 3.1k | Rust, TypeScript, CSS | 155 | 11 |\n| · · dashboard | 980 | TypeScript, CSS | 35 | 3 |\n| · ledger-service | 3.1k | Java | 75 | 6 |\n| · voxel-sandbox | ≥5.4k | Rust | ≥40 | ≥0 |\n| api | 1.3k | Python | 66 | 5 |\n| web | 2.3k | TypeScript | 56 | 4 |\n\n| Repository | Code | Top languages | Commits | Merges |\n|---|--:|---|--:|--:|\n| atlas-api | 3.1k | Rust, TypeScript, CSS | 155 | 11 |\n| api + web | 3.6k | TypeScript, Python | 116 | 8 |\n\n**Not attributable to selected contributors**\n\n| | Python |\n|---|---|\n| **Backend** | FastAPI |\n| **Data** | Polars |\n\n| Project | Code | Top languages | Commits | Merges |\n|---|--:|---|--:|--:|\n| code / data-notebooks | 540 | Python | — | — |",
   "alt": "![Example portfolio \\(hypothetical\\): JavaScript / TypeScript, Python, Rust, Shared](s.svg)"
  },
  "nested": {
   "main": {
    "summary": [
     [
      "outer",
      "3",
      "Python",
      "2",
      "0"
     ],
     [
      "inner",
      "2",
      "Python",
      "1",
      "0"
     ]
    ],
    "repos": [
     [
      "o",
      "1",
      "Python",
      "1",
      "0"
     ]
    ],
    "cells": [
     "backend/python: FastAPI",
     "backend/rust: Axum"
    ]
   },
   "separate": null,
   "empty": null,
   "note": null,
   "markdown": "| | Python | Rust |\n|---|---|---|\n| **Backend** | FastAPI | Axum |\n\n| Project | Code | Top languages | Commits | Merges |\n|---|--:|---|--:|--:|\n| outer | 3 | Python | 2 | 0 |\n| · inner | 2 | Python | 1 | 0 |\n\n| Repository | Code | Top languages | Commits | Merges |\n|---|--:|---|--:|--:|\n| o | 1 | Python | 1 | 0 |",
   "alt": "![Stack matrix: Python, Rust](s.svg)"
  },
  "nongit_outer": {
   "main": {
    "summary": [
     [
      "outer",
      "5",
      "Python",
      "2",
      "0"
     ],
     [
      "inner",
      "5",
      "Python",
      "2",
      "0"
     ]
    ],
    "repos": [],
    "cells": [
     "backend/rust: Axum"
    ]
   },
   "separate": {
    "summary": [
     [
      "outer",
      "1",
      "Python",
      "—",
      "—"
     ]
    ],
    "repos": [],
    "cells": [
     "backend/python: FastAPI"
    ]
   },
   "empty": null,
   "note": null,
   "markdown": "| | Rust |\n|---|---|\n| **Backend** | Axum |\n\n| Project | Code | Top languages | Commits | Merges |\n|---|--:|---|--:|--:|\n| outer | 5 | Python | 2 | 0 |\n| · inner | 5 | Python | 2 | 0 |\n\n**Not attributable to selected contributors**\n\n| | Python |\n|---|---|\n| **Backend** | FastAPI |\n\n| Project | Code | Top languages | Commits | Merges |\n|---|--:|---|--:|--:|\n| outer | 1 | Python | — | — |",
   "alt": "![Stack matrix: Rust](s.svg)"
  },
  "empty_contributors": {
   "main": {
    "summary": [],
    "repos": [],
    "cells": []
   },
   "separate": {
    "summary": [
     [
      "folder",
      "3",
      "Python",
      "—",
      "—"
     ]
    ],
    "repos": [],
    "cells": [
     "backend/python: FastAPI"
    ]
   },
   "empty": "No work attributed to the selected contributors",
   "note": null,
   "markdown": "No work attributed to the selected contributors\n\n**Not attributable to selected contributors**\n\n| | Python |\n|---|---|\n| **Backend** | FastAPI |\n\n| Project | Code | Top languages | Commits | Merges |\n|---|--:|---|--:|--:|\n| folder | 3 | Python | — | — |",
   "alt": "![Stack matrix: No work attributed to the selected contributors](s.svg)"
  },
  "incomplete_missing": {
   "main": {
    "summary": [
     [
      "p",
      "≥0",
      "",
      "≥0",
      "≥0"
     ]
    ],
    "repos": [],
    "cells": []
   },
   "separate": null,
   "empty": "No work could be attributed: 1 repository is incomplete.",
   "note": null,
   "markdown": "No work could be attributed: 1 repository is incomplete.\n\n| Project | Code | Top languages | Commits | Merges |\n|---|--:|---|--:|--:|\n| p | ≥0 | — | ≥0 | ≥0 |",
   "alt": "![Stack matrix: No work could be attributed: 1 repository is incomplete.](s.svg)"
  },
  "incomplete_mixed": {
   "main": {
    "summary": [
     [
      "ok",
      "4",
      "Python",
      "1",
      "0"
     ],
     [
      "slow",
      "≥2",
      "Python",
      "≥1",
      "≥0"
     ]
    ],
    "repos": [],
    "cells": [
     "backend/python: FastAPI",
     "backend/rust: Axum"
    ]
   },
   "separate": null,
   "empty": null,
   "note": "1 repository is incomplete (1 time limit)",
   "markdown": "| | Python | Rust |\n|---|---|---|\n| **Backend** | FastAPI | Axum |\n\n| Project | Code | Top languages | Commits | Merges |\n|---|--:|---|--:|--:|\n| ok | 4 | Python | 1 | 0 |\n| slow | ≥2 | Python | ≥1 | ≥0 |\n\n1 repository is incomplete (1 time limit)",
   "alt": "![Stack matrix: Python, Rust](s.svg)"
  },
  "shallow_empty": {
   "main": {
    "summary": [
     [
      "p",
      "0",
      "",
      "≥0",
      "≥0"
     ]
    ],
    "repos": [],
    "cells": []
   },
   "separate": null,
   "empty": "No work attributed in the history that could be read: 1 repository has shallow history.",
   "note": null,
   "markdown": "No work attributed in the history that could be read: 1 repository has shallow history.\n\n| Project | Code | Top languages | Commits | Merges |\n|---|--:|---|--:|--:|\n| p | 0 | — | ≥0 | ≥0 |",
   "alt": "![Stack matrix: No work attributed in the history that could be read: 1 repository has shallow history.](s.svg)"
  },
  "shallow_incomplete": {
   "main": {
    "summary": [
     [
      "p",
      "≥0",
      "",
      "≥0",
      "≥0"
     ],
     [
      "q",
      "≥0",
      "",
      "≥0",
      "≥0"
     ]
    ],
    "repos": [],
    "cells": []
   },
   "separate": null,
   "empty": "No work could be attributed: 2 repositories are incomplete and 1 repository has shallow history.",
   "note": null,
   "markdown": "No work could be attributed: 2 repositories are incomplete and 1 repository has shallow history.\n\n| Project | Code | Top languages | Commits | Merges |\n|---|--:|---|--:|--:|\n| p | ≥0 | — | ≥0 | ≥0 |\n| q | ≥0 | — | ≥0 | ≥0 |",
   "alt": "![Stack matrix: No work could be attributed: 2 repositories are incomplete and 1 repository has shallow history.](s.svg)"
  },
  "unreadable_all_scope": {
   "main": {
    "summary": [
     [
      "p",
      "≥3",
      "Python",
      "≥0",
      "≥0"
     ]
    ],
    "repos": [],
    "cells": [
     "backend/python: FastAPI"
    ]
   },
   "separate": null,
   "empty": null,
   "note": "1 repository is incomplete (1 unreadable)",
   "markdown": "| | Python |\n|---|---|\n| **Backend** | FastAPI |\n\n| Project | Code | Top languages | Commits | Merges |\n|---|--:|---|--:|--:|\n| p | ≥3 | Python | ≥0 | ≥0 |\n\n1 repository is incomplete (1 unreadable)",
   "alt": "![Stack matrix: Python](s.svg)"
  }
 }
}''')


def lang(lid: str) -> str:
    return TAXONOMY["languages"].get(lid, {}).get("name", lid)


def all_scoped() -> dict:
    art = copy.deepcopy(EXAMPLE)
    art["scope"] = "all"
    for r in art["repos"]:
        r["scope"] = "all"
    return art


def labels(m: dict) -> list[str]:
    return [i["label"] for v in m["cells"].values() for i in v]


def _rows(rows: list) -> list:
    return [[r["label"], r["code"], ", ".join(r["languages"]), r["commits"], r["merges"]] for r in rows]


def _section(sec: dict) -> dict:
    return {"summary": _rows(sec["summary"]), "repos": _rows(sec["repos"]),
            "cells": sorted(f"{r}/{c}: " + ", ".join(i["label"] for i in v) for (r, c), v in sec["cells"].items())}


class ConsistencyTest(unittest.TestCase):
    def test_example_and_edge_artifacts_match_the_shared_expectations(self):
        arts = {"example": EXAMPLE, **CONSISTENCY["artifacts"]}
        for name, art in arts.items():
            m = render.build_matrix(art, TAXONOMY)
            got = {"main": _section(m), "separate": _section(m["extra"]) if m["extra"] else None, "empty": m.get("empty"), "note": m.get("note"), "markdown": render.text_version(m),
                   "alt": render.snippets(m, "s.svg", 1, 1).split("\n")[1]}
            self.assertEqual(got, CONSISTENCY["expected"][name], name)

    def test_incomplete_repositories_show_in_svg(self):
        arts = CONSISTENCY["artifacts"]
        svg = render.render_svg(render.build_matrix(arts["incomplete_missing"], TAXONOMY))[0]
        self.assertIn("No work could be attributed: 1 repository is incomplete", svg)
        self.assertNotIn("No work attributed", svg)
        svg = render.render_svg(render.build_matrix(arts["incomplete_mixed"], TAXONOMY))[0]
        self.assertIn("1 repository is incomplete (1 time limit)", svg)

    def test_nongit_folder_around_a_contributor_repo(self):
        m = render.build_matrix(CONSISTENCY["artifacts"]["nongit_outer"], TAXONOMY)
        # main: the folder is a structural row with the contributor subtree sums only, the repo indented under it
        self.assertEqual([(r["label"], r["depth"], r["code"], r["commits"]) for r in m["summary"]], [("outer", 0, "5", "2"), ("inner", 1, "5", "2")])
        # separate: the folder's own numbers
        self.assertEqual([(r["label"], r["code"], r["commits"]) for r in m["extra"]["summary"]], [("outer", "1", DASH)])


class MatrixTest(unittest.TestCase):
    def test_matrix_rolls_up_and_orders_by_taxonomy(self):
        m = render.build_matrix(EXAMPLE, TAXONOMY)
        rows = [r for r, _ in m["rows"]]
        cols = [c for c, _ in m["cols"]]
        self.assertEqual(cols[-1], "shared")  # shared always last
        self.assertIn("backend", rows)  # api rolled up into backend
        self.assertNotIn("api", rows)
        self.assertLess(rows.index("backend"), rows.index("database"))
        self.assertEqual([i["label"] for i in m["cells"][("backend", "rust")]], ["Axum"])

    def test_no_rollup_keeps_sub_functions(self):
        rows = [r for r, _ in render.build_matrix(EXAMPLE, TAXONOMY, rollup=False)["rows"]]
        self.assertIn("api", rows)

    def test_inferred_items_sort_last_and_render_dashed(self):
        m = render.build_matrix(EXAMPLE, TAXONOMY)
        frontend = m["cells"][("frontend", "javascript")]
        self.assertEqual([(i["label"], i["inferred"]) for i in frontend], [("Next.js", False), ("React", True)])
        svg, _, _ = render.render_svg(m)
        self.assertIn('class="ci"', svg)
        self.assertIn("dashed = inferred", svg)

    def test_main_matrix_keeps_scoped_observations_only(self):
        m = render.build_matrix(EXAMPLE, TAXONOMY)
        fastapi = [i for i in m["cells"][("backend", "python")] if i["label"] == "FastAPI"]
        self.assertEqual([i["projects"] for i in fastapi], [["shop-api"]])
        self.assertNotIn("Polars", labels(m))  # only observed in the data-notebooks node
        self.assertEqual(labels(m).count("PostgreSQL"), 1)
        pg = next(i for v in m["cells"].values() for i in v if i["label"] == "PostgreSQL")
        self.assertEqual(pg["projects"], ["atlas-api", "ledger-service", "shop-api"])
        self.assertFalse(pg["unverified"])

    def test_separate_section_has_the_unattributable_work(self):
        m = render.build_matrix(EXAMPLE, TAXONOMY)
        extra = m["extra"]
        self.assertEqual(extra["heading"], "Not attributable to selected contributors")
        self.assertEqual(sorted(labels(extra)), ["FastAPI", "Polars"])
        self.assertEqual([i["projects"] for v in extra["cells"].values() for i in v], [["data-notebooks"]] * 2)
        self.assertEqual(len(extra["summary"]), 1)
        row = extra["summary"][0]
        self.assertEqual((row["label"], row["depth"]), ("code / data-notebooks", 0))
        self.assertEqual((row["code"], row["languages"], row["commits"], row["merges"]), ("540", [lang("python")], DASH, DASH))

    def test_unfiltered_artifact_has_one_section(self):
        m = render.build_matrix(all_scoped(), TAXONOMY)
        self.assertIsNone(m["extra"])
        self.assertIn("Polars", labels(m))
        by = {r["id"]: r for r in m["summary"]}
        self.assertEqual(by["code"]["code"], GE + "12.2k")  # 11629 + 540 = 12169, voxel-sandbox skipped files
        self.assertEqual(by["data-notebooks"]["commits"], DASH)
        self.assertEqual(by["code"]["commits"], GE + "270")  # data-notebooks has no history to add
        self.assertEqual([r["id"] for r in m["summary"]], [p["id"] for p in EXAMPLE["projects"]])
        svg, _, _ = render.render_svg(m)
        self.assertNotIn("Not attributable", svg)
        self.assertNotIn("Not attributable", render.text_version(m))

    def test_contributor_scope_without_git_work_keeps_folder_work_separate(self):
        art = copy.deepcopy(EXAMPLE)
        art["repos"] = [r for r in art["repos"] if r["id"] == "repo-2"]
        art["projects"] = [{"id": "data-notebooks", "name": "data-notebooks", "repo": "repo-2",
                            "languages": EXAMPLE["projects"][3]["languages"]}]
        art["commits"] = []
        art["entries"] = [e for e in art["entries"] if e["technology"] == "fastapi"]
        art["entries"][0]["observations"] = [o for o in art["entries"][0]["observations"] if o["project"] == "data-notebooks"]
        m = render.build_matrix(art, TAXONOMY)
        self.assertEqual((m["rows"], m["summary"]), ([], []))
        self.assertEqual(m["empty"], "No work attributed to the selected contributors")
        self.assertEqual(labels(m["extra"]), ["FastAPI"])
        svg, _, _ = render.render_svg(m)
        ET.fromstring(svg)
        self.assertIn("No work attributed to the selected contributors", svg)
        self.assertNotIn("No technologies detected", svg)
        text = render.text_version(m)
        self.assertTrue(text.startswith("No work attributed to the selected contributors\n\n**Not attributable"))
        self.assertEqual(render.build_matrix(EXAMPLE, TAXONOMY).get("empty"), None)

    def test_empty_message_ignores_display_options(self):
        art = {
            "scope": "contributors", "taxonom_version": "1.0.0",
            "repos": [{"id": "r", "name": "r", "history": "full", "scope": "contributors"}],
            "projects": [{"id": "p", "name": "p", "repo": "r", "languages": {"python": {"files": 1, "code": 10, "comment": 0, "blank": 0}}}],
            "commits": [], "entries": [],
        }
        for summary in (True, False):
            m = render.build_matrix(art, TAXONOMY, summary=summary)
            self.assertNotIn("empty", m)
            self.assertNotIn("No work attributed", render.render_svg(m)[0])
            self.assertNotIn("No work attributed", render.text_version(m))

    def test_unverified_items_get_a_question_mark_in_markdown(self):
        art = copy.deepcopy(EXAMPLE)
        for e in art["entries"]:
            if e["technology"] == "axum":
                e["observations"][0]["use"] = "not_checked"
        m = render.build_matrix(art, TAXONOMY)
        table = render.markdown_table(m)
        self.assertIn("Axum?", table)
        self.assertNotIn("PostgreSQL?", table)  # one found observation keeps it verified
        self.assertNotIn("?", render.markdown_table(render.build_matrix(EXAMPLE, TAXONOMY)))

    def test_unknown_technology_is_shown_by_id(self):
        art = copy.deepcopy(EXAMPLE)
        art["entries"][0]["technology"] = "home-grown-framework"
        m = render.build_matrix(art, TAXONOMY)
        self.assertIn("home-grown-framework", labels(m))


class SummaryTest(unittest.TestCase):
    def rows(self):
        return {r["id"]: r for r in render.build_matrix(EXAMPLE, TAXONOMY)["summary"]}

    def test_contract_table(self):
        css = lang("css")
        expected = {  # id: (depth, code, languages, commits, merges)
            "code": (0, GE + "11.6k", ["Rust", "Java", "TypeScript"], GE + "270", GE + "17"),
            "atlas-api": (1, "3.1k", ["Rust", "TypeScript", css], "155", "11"),
            "dashboard": (2, "980", ["TypeScript", css], "35", "3"),
            "ledger-service": (1, "3.1k", ["Java"], "75", "6"),
            "voxel-sandbox": (1, GE + "5.4k", ["Rust"], GE + "40", GE + "0"),
            "shop-api": (0, "1.3k", ["Python"], "66", "5"),
            "shop-web": (0, "2.3k", ["TypeScript"], "56", "4"),
        }
        rows = self.rows()
        self.assertEqual(set(rows), set(expected))  # data-notebooks is not in the main summary
        for pid, (depth, code, langs, commits, merges) in expected.items():
            r = rows[pid]
            self.assertEqual((r["depth"], r["code"], r["languages"], r["commits"], r["merges"]), (depth, code, langs, commits, merges), pid)

    def test_repository_totals(self):
        m = render.build_matrix(EXAMPLE, TAXONOMY)
        got = [(r["label"], r["code"], r["languages"], r["commits"], r["merges"]) for r in m["repos"]]
        self.assertEqual(got, [
            ("atlas-api", "3.1k", ["Rust", "TypeScript", lang("css")], "155", "11"),
            ("api + web", "3.6k", ["TypeScript", "Python"], "116", "8"),
        ])
        svg, _, _ = render.render_svg(m)
        self.assertIn(">Repository<", svg)
        text = render.text_version(m)
        self.assertIn("| Repository | Code | Top languages | Commits | Merges |", text)
        self.assertIn("| api + web | 3.6k | TypeScript, Python | 116 | 8 |", text)
        self.assertEqual(render.build_matrix(EXAMPLE, TAXONOMY, summary=False)["repos"], [])

    def test_shared_commit_counts_once_in_repository_total(self):
        art = {
            "scope": "contributors", "taxonom_version": "1.0.0",
            "repos": [{"id": "r", "name": "mono", "history": "full", "scope": "contributors"}],
            "projects": [{"id": "api", "name": "api", "repo": "r"}, {"id": "web", "name": "web", "repo": "r"}],
            "commits": [{"repo": "r", "projects": ["api", "web"], "commits": 1, "merges": 0}],
            "entries": [],
        }
        m = render.build_matrix(art, TAXONOMY)
        self.assertEqual([(r["label"], r["commits"]) for r in m["summary"]], [("api", "1"), ("web", "1")])
        self.assertEqual([(r["label"], r["commits"]) for r in m["repos"]], [("mono", "1")])

    def test_nested_repository_total_is_decomposable(self):
        def node(i, repo, code, parent=None):
            n = {"id": i, "name": i, "repo": repo, "languages": {"python": {"files": 1, "code": code, "comment": 0, "blank": 0}}}
            return {**n, "parent": parent} if parent else n
        repos = [{"id": r, "name": r, "history": "full", "scope": "contributors"} for r in ("o", "i")]
        art = {"scope": "contributors", "taxonom_version": "1.0.0", "repos": repos, "entries": [],
               "projects": [node("outer", "o", 1), node("inner", "i", 2, "outer")],
               "commits": [{"repo": "o", "projects": ["outer"], "commits": 1, "merges": 0},
                           {"repo": "i", "projects": ["inner"], "commits": 1, "merges": 0}]}
        m = render.build_matrix(art, TAXONOMY)
        self.assertEqual([(r["label"], r["code"], r["commits"]) for r in m["summary"]], [("outer", "3", "2"), ("inner", "2", "1")])
        # inner's own total is already its project row; only the outer's own 1 / 1 is hidden
        self.assertEqual([(r["label"], r["code"], r["commits"]) for r in m["repos"]], [("o", "1", "1")])

    def test_group_of_single_repo_nodes_needs_no_repository_table(self):
        art = {"scope": "contributors", "taxonom_version": "1.0.0", "entries": [], "commits": [],
               "repos": [{"id": r, "name": r, "history": "full", "scope": "contributors"} for r in ("a", "b")],
               "projects": [{"id": "g", "name": "g"}, {"id": "pa", "name": "pa", "parent": "g", "repo": "a"},
                            {"id": "pb", "name": "pb", "parent": "g", "repo": "b"}]}
        self.assertEqual(render.build_matrix(art, TAXONOMY)["repos"], [])

    def test_tree_order(self):
        ids = [r["id"] for r in render.build_matrix(EXAMPLE, TAXONOMY)["summary"]]
        self.assertEqual(ids, ["code", "atlas-api", "dashboard", "ledger-service", "voxel-sandbox", "shop-api", "shop-web"])

    def test_labels_fall_back_to_the_id(self):
        tax = copy.deepcopy(TAXONOMY)
        tax["languages"].pop("css", None)
        row = next(r for r in render.build_matrix(EXAMPLE, tax)["summary"] if r["id"] == "dashboard")
        self.assertEqual(row["languages"], ["TypeScript", "css"])

    def test_group_without_scoped_descendants_is_omitted(self):
        art = copy.deepcopy(EXAMPLE)
        art["projects"].append({"id": "archive", "name": "archive"})
        art["projects"].append({"id": "old", "name": "old", "parent": "archive", "repo": "repo-2"})
        ids = [r["id"] for r in render.build_matrix(art, TAXONOMY)["summary"]]
        self.assertNotIn("archive", ids)
        extra = [r["label"] for r in render.build_matrix(art, TAXONOMY)["extra"]["summary"]]
        self.assertEqual(extra, ["code / data-notebooks", "archive / old"])

    def test_rounding(self):
        f = render.fmt_count
        self.assertEqual([f(n) for n in (0, 980, 999, 1000, 1049, 1050, 1250, 3129, 11629, 12000, 999949, 999950, 1_250_000, 2_000_000)],
                         ["0", "980", "999", "1k", "1k", "1.1k", "1.3k", "3.1k", "11.6k", "12k", "999.9k", "1M", "1.3M", "2M"])

    def test_no_summary(self):
        m = render.build_matrix(EXAMPLE, TAXONOMY, summary=False)
        self.assertEqual((m["summary"], m["extra"]["summary"]), ([], []))
        svg, _, _ = render.render_svg(m)
        self.assertNotIn(">Commits<", svg)
        self.assertNotIn("Commits", render.text_version(m))
        with_summary, _, _ = render.render_svg(render.build_matrix(EXAMPLE, TAXONOMY))
        self.assertIn(">Commits<", with_summary)


HOSTILE = {
    "control": "a\x1bb",
    "noncharacters": "n\ufffe\uffffn",
    "surrogate": "s\ud800s",
    "bidi": "b\u202eevil\u2069b",
    "markup": "<&\"'>x",
}


class EnumValidationTest(unittest.TestCase):
    def test_unknown_enum_values_are_reported(self):
        art = {"scope": "bogus", "repos": [{"id": "r", "history": "full", "scope": "contributors", "incomplete": "bogus"}],
               "entries": [{"technology": "t", "observations": [{"project": "p", "source": "x", "use": "y", "evidence": [{"kind": "z"}]}]}]}
        got = render.enum_errors(art)
        self.assertEqual(len(got), 5)
        self.assertTrue(any("incomplete 'bogus'" in e for e in got))
        self.assertEqual(render.enum_errors(EXAMPLE), [])

    def test_cli_rejects_a_bogus_artifact(self):
        art = copy.deepcopy(EXAMPLE)
        art["repos"][0]["incomplete"] = "bogus"
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        (tmp / "a.json").write_text(json.dumps(art), encoding="utf-8")
        with self.assertRaises(SystemExit) as cm:
            render.main([str(tmp / "a.json"), "--out-dir", str(tmp / "out")])
        self.assertIn("unknown incomplete 'bogus'", str(cm.exception))
        self.assertFalse((tmp / "out").exists())


class HostileTextTest(unittest.TestCase):
    def hostile_artifact(self, name: str) -> dict:
        art = copy.deepcopy(EXAMPLE)
        art["subject"] = {"label": name}
        art["repos"][4]["name"] = name
        for p in art["projects"]:
            if p["id"] in ("shop-api", "data-notebooks"):
                p["name"] = name
        art["entries"][0]["technology"] = name  # unknown technology: shown by id
        return art

    def test_every_class_gives_well_formed_svg(self):
        for kind, name in HOSTILE.items():
            m = render.build_matrix(self.hostile_artifact(name), TAXONOMY)
            svg, _, _ = render.render_svg(m)
            ET.fromstring(svg.encode("utf-8"))  # raises on invalid characters
            for bad in ("\x1b", "\ufffe", "\uffff", "\u202e", "\u2069"):
                self.assertNotIn(bad, svg, kind)
            self.assertNotIn("\ud800", svg, kind)
        m = render.build_matrix(self.hostile_artifact("a\x1bb"), TAXONOMY)
        self.assertIn("ab", [r["label"] for r in m["summary"] if r["id"] == "shop-api"])

    def test_markup_is_escaped(self):
        svg, _, _ = render.render_svg(render.build_matrix(self.hostile_artifact(HOSTILE["markup"]), TAXONOMY))
        self.assertIn("&lt;&amp;&quot;&#x27;&gt;x", svg)
        self.assertNotIn("<&", svg)

    def test_long_names_are_truncated_with_an_ellipsis(self):
        m = render.build_matrix(self.hostile_artifact("x" * 500), TAXONOMY)
        label = next(r["label"] for r in m["summary"] if r["id"] == "shop-api")
        self.assertEqual(label, "x" * 59 + "…")
        self.assertEqual(m["title"], "x" * 79 + "…")
        self.assertLess(render.render_svg(m)[1], 1500)

    def test_markdown_keeps_one_row_per_line_and_escapes_syntax(self):
        name = "p|q\nz `t`"
        text = render.text_version(render.build_matrix(self.hostile_artifact(name), TAXONOMY))
        self.assertIn("p\\|q z \\`t\\`", text)
        for line in text.split("\n"):
            self.assertTrue(line == "" or line.startswith(("|", "**", "No ")), line)
        for lead in ("#h", "-d"):
            text = render.text_version(render.build_matrix(self.hostile_artifact(lead), TAXONOMY))
            self.assertIn("| \\" + lead + " |", text)

    def test_angle_brackets_and_ampersands_are_entities_in_cells_and_alt(self):
        m = render.build_matrix(self.hostile_artifact("<b>&x>"), TAXONOMY)
        self.assertIn("| &lt;b&gt;&amp;x&gt; |", render.text_version(m))
        m = render.build_matrix(self.hostile_artifact("<i>t</i>"), TAXONOMY)
        self.assertTrue(render.snippets(m, "s.svg", 10, 10).split("\n")[1].startswith("![&lt;i&gt;t&lt;/i&gt;: "))

    def test_no_entries_message_is_shared(self):
        art = copy.deepcopy(EXAMPLE)
        art["entries"] = []
        m = render.build_matrix(art, TAXONOMY)
        self.assertIn("No technologies detected", render.render_svg(m)[0])
        self.assertIn("No technologies detected", render.text_version(m))


class OutputTest(unittest.TestCase):
    def test_svg_is_well_formed_and_contains_every_technology(self):
        svg, width, height = render.render_svg(render.build_matrix(EXAMPLE, TAXONOMY))
        root = ET.fromstring(svg)
        self.assertEqual(root.tag, f"{SVG_NS}svg")
        self.assertEqual((int(root.get("width")), int(root.get("height"))), (width, height))
        texts = {t.text for t in root.iter(f"{SVG_NS}text")}
        for name in ("Axum", "FastAPI", "Polars", "PostgreSQL", "Docker", "Rust", "Shared",
                     "Not attributable to selected contributors", "code / data-notebooks", GE + "11.6k", "api"):
            self.assertIn(name, texts)
        self.assertIn("prefers-color-scheme:dark", svg)
        # every drawn element stays inside the canvas
        for t in root.iter(f"{SVG_NS}text"):
            self.assertLessEqual(float(t.get("x")), width)
            self.assertLessEqual(float(t.get("y")), height)

    def test_text_is_escaped(self):
        art = copy.deepcopy(EXAMPLE)
        art["subject"] = {"label": '<Jo & "Co">'}
        art["projects"][1]["name"] = "<b>&api"
        m = render.build_matrix(art, TAXONOMY)
        svg, _, _ = render.render_svg(m)
        ET.fromstring(svg)  # still well-formed
        self.assertNotIn("<Jo", svg)
        self.assertNotIn("<b>", svg)

    def test_markdown_text_version(self):
        text = render.text_version(render.build_matrix(EXAMPLE, TAXONOMY))
        self.assertIn("| **Backend** |", text)
        self.assertIn("*React*", text)  # inferred in italics
        self.assertIn("**Not attributable to selected contributors**", text)
        self.assertIn("| Project | Code | Top languages | Commits | Merges |", text)
        self.assertIn("| code | " + GE + "11.6k | Rust, Java, TypeScript | " + GE + "270 | " + GE + "17 |", text)
        self.assertIn("| · atlas-api | 3.1k |", text)  # indentation glyph, one per depth level
        self.assertIn("| · · dashboard | 980 |", text)
        self.assertIn("| api | 1.3k | Python | 66 | 5 |", text)
        self.assertIn(f"| code / data-notebooks | 540 | Python | {DASH} | {DASH} |", text)
        # every table has a consistent column count
        tables, current = [], []
        for line in text.splitlines() + [""]:
            if line.startswith("|"):
                current.append(line.count("|") - line.count("\\|"))
            elif current:
                tables.append(current)
                current = []
        self.assertEqual(len(tables), 5)  # matrix, summary and repositories, then the separate matrix and summary
        for t in tables:
            self.assertEqual(len(set(t)), 1)

    def test_cli_writes_svg_and_markdown(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            art = tmp / "stackistiq.json"
            art.write_text(json.dumps(EXAMPLE), encoding="utf-8")
            render.main([str(art), "--out-dir", str(tmp / "out"), "--title", "Gustav"])
            svg = (tmp / "out" / "stackistiq.svg").read_text(encoding="utf-8")
            md = (tmp / "out" / "stackistiq.md").read_text(encoding="utf-8")
            self.assertIn(">Gustav<", svg)
            self.assertIn("](stackistiq.svg)", md)
            self.assertIn('<img src="stackistiq.svg"', md)
            self.assertIn("| Project | Code |", md)
            render.main([str(art), "--out-dir", str(tmp / "out2"), "--no-summary"])
            self.assertNotIn("Commits", (tmp / "out2" / "stackistiq.md").read_text(encoding="utf-8"))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_cli_rejects_the_old_artifact_shape(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            art = tmp / "old.json"
            art.write_text(json.dumps({"entries": [{"technology": "axum", "ecosystem": "rust", "function": "api"}]}), encoding="utf-8")
            with self.assertRaises(SystemExit):
                render.main([str(art), "--out-dir", str(tmp)])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
