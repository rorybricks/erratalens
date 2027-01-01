# SPDX-License-Identifier: Apache-2.0
# Original starter portions: MIT; see LICENSES/MIT-starter.txt.
from app import create_app, connect
import intelligence
app = create_app()
intelligence.start(app, connect)
