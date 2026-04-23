# SPDX-License-Identifier: GPL-2.0-only
#
# kremail documentation build configuration

import glob

project = 'kremail'
copyright = '2018-2026, Thomas Gleixner, Konstantin Ryabitsev'
author = 'Thomas Gleixner, Konstantin Ryabitsev'

extensions = []

templates_path = ['sphinx_templates']
source_suffix = '.rst'
master_doc = 'index'
exclude_patterns = ['_build', 'Thumbs.db', '.DS_Store']
pygments_style = 'sphinx'

# -- HTML output

html_theme = 'sphinx_rtd_theme'

html_theme_options = {
    'navigation_depth': 3,
}

# -- Manual page output

man_pages = []

for f in glob.glob('man1/*.rst'):
    src = f.replace('.rst', '')
    dst = src.split('/')[1]
    man_pages.append((src, dst, '%s Documentation' % dst, [author], 1))

for f in glob.glob('man5/*.rst'):
    src = f.replace('.rst', '')
    dst = src.split('/')[1]
    man_pages.append((src, dst, '%s Documentation' % dst, [author], 5))
