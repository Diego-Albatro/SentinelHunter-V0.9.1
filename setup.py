from setuptools import setup, find_packages

setup(
    name="sentinelhunter",
    version="2.0",
    packages=find_packages(),
    install_requires=[
        "requests",
        "beautifulsoup4",
        "tqdm"
    ],
    entry_points={
        "console_scripts": [
            "sentinelhunter=core.scanner:main",
        ],
    },
)