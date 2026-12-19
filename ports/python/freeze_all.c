/* Makes every frozen module of CPython in one run (tools/build_python.py freeze).
 *
 * CPython's build runs Programs/_freeze_module once per module on the build machine.
 * That helper is the interpreter core, so here it is a PrismOS program, run once in
 * QEMU: the Python sources are compiled in as text (freeze_inputs.h, generated), each is
 * compiled and marshalled by the helper's own code, and all the headers are written
 * into one file, each after a line "@@@ <its path in the source tree>".
 */
#define main prism_unused_freeze_main
#include "Programs/_freeze_module.c"
#undef main

#include "freeze_inputs.h"

int
main(int argc, char **argv)
{
    const char *out = argc > 1 ? argv[1] : "/var/python-frozen.out";
    FILE *all = fopen(out, "w");
    if (all == NULL) {
        printf("python-freeze: cannot write %s\n", out);
        return 1;
    }
    runtime_init();
    int count = 0;
    for (const struct prism_freeze_input *in = prism_freeze_inputs; in->name != NULL; in++, count++) {
        PyObject *marshalled = compile_and_marshal(in->name, in->text);
        if (marshalled == NULL) {
            PyErr_Print();
            printf("python-freeze: FAILED at %s\n", in->name);
            return 1;
        }
        char *arrayname = get_varname(in->name, "_Py_M__");
        fprintf(all, "@@@ %s\n%s\n", in->header, header);
        write_code(all, marshalled, arrayname);
        free(arrayname);
        Py_DECREF(marshalled);
    }
    if (ferror(all) || fclose(all) != 0) {
        printf("python-freeze: FAILED writing %s\n", out);
        return 1;
    }
    Py_Finalize();
    printf("python-freeze: %d modules written to %s\n", count, out);
    printf("python-freeze: done\n");
    return 0;
}
