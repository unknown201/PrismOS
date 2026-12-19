/* The `python` program of the PrismOS build (tools/build_python.py): CPython's own
 * Programs/python.c with one setting.
 *
 * CPython finds itself by looking for its name on PATH; a PrismOS program has no file of
 * its own to find. Programs answer at /bin/NAME (user/prism-posix), so `sys.executable`
 * is set to /bin/python: that is what starts another interpreter (the manifest
 * `bin-python`, which has no library of its own and so gets its caller's app folder).
 */
#include "Python.h"

int
main(int argc, char **argv)
{
    PyConfig config;
    PyConfig_InitPythonConfig(&config);
    PyStatus status = PyConfig_SetBytesArgv(&config, argc, argv);
    if (!PyStatus_Exception(status)) {
        status = PyConfig_SetString(&config, &config.executable, L"/bin/python");
    }
    if (!PyStatus_Exception(status)) {
        status = Py_InitializeFromConfig(&config);
    }
    PyConfig_Clear(&config);
    if (PyStatus_Exception(status)) {
        Py_ExitStatusException(status);
    }
    return Py_RunMain();
}
