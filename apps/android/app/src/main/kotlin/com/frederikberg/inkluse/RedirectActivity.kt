package com.frederikberg.inkluse

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import kotlinx.coroutines.launch

/**
 * Where the browser leaves the sign-in: the provider redirects to the app's scheme and this activity
 * hands the full address to the sign-in, then brings the app forward. It draws nothing. Whether the
 * address belongs to the attempt in progress is the sign-in's decision: any app can fire this intent.
 */
class RedirectActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val graph = (application as InkluseApp).currentGraph()
        intent?.data?.toString()?.let { callback ->
            graph.appScope.launch { graph.signIn.complete(callback) }
        }
        startActivity(
            Intent(this, MainActivity::class.java).addFlags(
                Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP,
            ),
        )
        finish()
    }
}
