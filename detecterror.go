package magic

// Form is one form of a Result, which libmagic finds with a call of its own.
type Form int

// The forms of a Result, as the flags of libmagic name them.
const (
	FormDescription Form = iota // Description, with no flag
	FormMIME                    // MIME, MAGIC_MIME_TYPE
	FormCharset                 // Charset, MAGIC_MIME_ENCODING
	FormExtensions              // Extensions, MAGIC_EXTENSION
	FormApple                   // Apple, MAGIC_APPLE
	FormContentType             // ContentType, MAGIC_MIME
)

// DetectError is the error of a detection in which one form or more failed,
// as libmagic reports with WithErrors (D72). The Result that comes with it
// holds the forms that did not fail, and "" for each form that failed. A
// form that is "" and did not fail is the answer of libmagic, which returns
// NULL with no error for some forms, such as the MIME encoding of a broken
// link.
type DetectError struct {
	// Forms holds each form that failed, in the order of the constants of
	// Form.
	Forms []Form
	// Errs holds the error of each form of Forms, at the same index.
	Errs []error
}

// Error returns the text of the first error, as file prints it.
func (e *DetectError) Error() string {
	if len(e.Errs) == 0 {
		return "magic: no form failed"
	}
	return e.Errs[0].Error()
}

// Unwrap returns the error of each form, so that errors.Is and errors.As
// find any of them.
func (e *DetectError) Unwrap() []error {
	return e.Errs
}

// Failed reports whether form f failed.
func (e *DetectError) Failed(f Form) bool {
	for _, g := range e.Forms {
		if g == f {
			return true
		}
	}
	return false
}
