/* dyn-textrel.so: compiled without position-independent code, so its text needs
 * relocating: a library PrismOS must refuse to load. */
int textrel_value = 5;
int *textrel_address(void)
{
	return &textrel_value;
}
