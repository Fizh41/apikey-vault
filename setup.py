from setuptools import setup, find_packages
setup(name="apikey-vault", version="1.0.0", packages=find_packages(),
    description="Encrypted API key manager with rotation and audit",
    long_description=open("README.md").read(), long_description_content_type="text/markdown",
    author="Fizh41", license="MIT", python_requires=">=3.8", install_requires=[],
    entry_points={"console_scripts": ["apikey-vault=apikey_vault.cli:main"]})