#include <keystone/keystone.h>

#include <stdlib.h>
#include <string.h>

FILE * outfile = NULL;

/* Fuzz-provided symbol table: one name + one 64-bit value, split from the
 * input. The resolver below hands them to keystone's fixup evaluation, which
 * is the code path this target exists to exercise (MCAssembler::evaluateFixup
 * -> KsSymResolver, llvm/lib/MC/MCAssembler.cpp): an application assembling
 * untrusted text with a symbol table (kstool labels, library users) resolves
 * attacker-influenced symbol names/values through exactly this callback. */
static char g_symname[128];
static uint64_t g_symvalue;
static int g_resolve;

static bool sym_resolver_cb(const char *symbol, uint64_t *value)
{
    if (g_resolve && symbol != NULL && strcmp(symbol, g_symname) == 0) {
        *value = g_symvalue;
        return true;
    }
    /* returning false drives the KS_ERR_ASM_SYMBOL_MISSING path */
    return false;
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    ks_engine *ks;
    ks_err err;
    size_t count;
    unsigned char *encode = NULL;
    size_t size;
    char * assembler;

    if (outfile == NULL) {
        // we compute the output
        outfile = fopen("/dev/null", "w");
        if (outfile == NULL) {
            printf("failed opening /dev/null\n");
            abort();
        }
    }

    /* input layout: name \0 value(8 LE bytes) asm-text(rest)
     * a name starting with 'x' stays unresolved so both fixup paths run */
    if (Size < 12) {
        return 0;
    }

    const uint8_t *nul = memchr(Data, 0, Size - 8);
    if (nul == NULL) {
        return 0;
    }
    size_t namelen = nul - Data;
    if (namelen == 0 || namelen >= sizeof(g_symname)) {
        return 0;
    }
    memcpy(g_symname, Data, namelen);
    g_symname[namelen] = 0;
    memcpy(&g_symvalue, nul + 1, sizeof(g_symvalue));
    g_resolve = (g_symname[0] != 'x');

    const uint8_t *text = nul + 1 + sizeof(g_symvalue);
    size_t textlen = Size - (text - Data);
    if (textlen < 1) {
        return 0;
    }

    err = ks_open(KS_ARCH_X86, KS_MODE_64, &ks);
    if (err != KS_ERR_OK) {
        printf("ERROR: failed on ks_open(), quit error = %u\n", err);
        abort();
    }

    err = ks_option(ks, KS_OPT_SYM_RESOLVER, (size_t)&sym_resolver_cb);
    if (err != KS_ERR_OK) {
        printf("ERROR: failed on ks_option(), quit error = %u\n", err);
        abort();
    }

    assembler = malloc(textlen + 1);
    memcpy(assembler, text, textlen);
    //null terminate string
    assembler[textlen] = 0;

    if (ks_asm(ks, assembler, 0, &encode, &size, &count) != KS_ERR_OK) {
        fprintf(outfile, "ERROR: ks_asm() failed & count = %lu, error = %u\n",
                count, ks_errno(ks));
    } else {
        fprintf(outfile, "%s = ", assembler);
        for (size_t i = 0; i < size; i++) {
            fprintf(outfile, "%02x ", encode[i]);
        }
        fprintf(outfile, "\n");
    }

    free(assembler);
    // NOTE: free encode after usage to avoid leaking memory
    if (encode != NULL) {
        ks_free(encode);
    }

    // close Keystone instance when done
    ks_close(ks);

    return 0;
}
