import os
from setuptools import setup


def read(name):
    with open(os.path.join(os.path.dirname(__file__), name), encoding='utf-8') as f:
        return f.read()


setup(
    name='python_jwt',
    version='4.1.2',
    description="Module for generating and verifying JSON Web Tokens",
    long_description=read('README.md'),
    long_description_content_type='text/markdown',
    keywords='jwt jws jose json web token security',
    author='David Halls',
    author_email='dave@davedoesdev.com',
    maintainer='nullpointer-hq',
    maintainer_email='hire.nullpointer@proton.me',
    url='https://github.com/nullpointer-hq/python-jwt',
    project_urls={
        'Source': 'https://github.com/nullpointer-hq/python-jwt',
        'Issues': 'https://github.com/nullpointer-hq/python-jwt/issues',
        'Security': 'https://github.com/nullpointer-hq/python-jwt/blob/master/SECURITY.md',
    },
    license='MIT',
    packages=['python_jwt'],
    install_requires=['jwcrypto>=1.4.2'],
    python_requires='>=3.6',
    classifiers=[
        'Intended Audience :: Developers',
        'License :: OSI Approved :: MIT License',
        'Programming Language :: Python :: 3',
        'Programming Language :: Python :: 3.10',
        'Programming Language :: Python :: 3.11',
        'Programming Language :: Python :: 3.12',
        'Programming Language :: Python :: 3.13',
        'Programming Language :: Python :: 3.14',
        'Programming Language :: Python :: Implementation :: CPython',
        'Topic :: Security :: Cryptography',
    ],
)
