package com.example.chabi

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent { MaterialTheme { App() } }
    }
}

@Composable
private fun App(model: AuthViewModel = viewModel()) {
    Scaffold { insets ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(insets)
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            when (model.screen) {
                Screen.Loading -> CircularProgressIndicator()
                Screen.NotConfigured -> {
                    Title("Not configured")
                    Text("Copy chabi.properties.example to chabi.properties, set the client ID and build again.")
                }
                Screen.SignedOut -> SignIn(model)
                Screen.SignedIn -> SignedIn(model)
            }
            model.message?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        }
    }
}

@Composable
private fun SignIn(model: AuthViewModel) {
    var creating by rememberSaveable { mutableStateOf(false) }
    var name by rememberSaveable { mutableStateOf("") }
    var email by rememberSaveable { mutableStateOf("") }
    // remember, not rememberSaveable: the password must not reach saved state.
    var password by remember { mutableStateOf("") }

    Title(if (creating) "Create account" else "Sign in")
    if (creating) Field("Name (optional)", name) { name = it }
    Field("Email", email, KeyboardType.Email) { email = it }
    Field("Password", password, KeyboardType.Password) { password = it }
    Button(
        enabled = !model.busy && email.isNotBlank() && password.isNotEmpty(),
        onClick = {
            val entered = password
            password = "" // do not keep it in the form longer than needed
            if (creating) model.register(name.trim(), email.trim(), entered) else model.signIn(email.trim(), entered)
        },
    ) { Text(if (creating) "Create account" else "Sign in") }
    TextButton(
        enabled = !model.busy,
        onClick = {
            creating = !creating
            password = ""
            model.clearMessage()
        },
    ) { Text(if (creating) "I already have an account" else "Create an account") }
}

@Composable
private fun SignedIn(model: AuthViewModel) {
    Title("Chabi demo")
    val profile = model.profile
    if (profile != null) {
        Text("Email: ${profile.email}")
        profile.name?.takeIf { it.isNotEmpty() }?.let { Text("Name: $it") }
        Text("Roles: ${profile.roles.joinToString().ifEmpty { "none" }}")
        Text("Permissions: ${profile.permissions.joinToString().ifEmpty { "none" }}")
    } else if (model.busy) {
        CircularProgressIndicator()
    }
    Button(enabled = !model.busy, onClick = model::loadProfile) { Text("Reload") }
    TextButton(enabled = !model.busy, onClick = model::signOut) { Text("Sign out") }
}

@Composable
private fun Title(text: String) = Text(text, style = MaterialTheme.typography.headlineMedium)

@Composable
private fun Field(label: String, value: String, type: KeyboardType = KeyboardType.Text, onChange: (String) -> Unit) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        singleLine = true,
        visualTransformation = if (type == KeyboardType.Password) {
            PasswordVisualTransformation()
        } else {
            VisualTransformation.None
        },
        keyboardOptions = KeyboardOptions(keyboardType = type),
        modifier = Modifier.fillMaxWidth(),
    )
}
